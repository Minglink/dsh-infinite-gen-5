import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

/**
 * Build a self-contained HTML document that mounts IG5's complete 2,958-line
 * `client.js` (all 10 tabs: Functions/CFG/Pseudocode/Slice, Strings, Listing/Structs,
 * Entropy/Scan, Crypto/Protocol Analysis, Investigation/Knowledge, HTTP/HTTPS Capture,
 * Patch Audit/Undo, x64dbg Runtime, and 44-Tool Matrix).
 *
 * @param {object} options
 * @param {'sidecar'|'mcp-app'} options.mode
 *   - 'sidecar': Uses native HTTP fetch('/ig5-jobs', '/ig5-data', '/ig5-diag', '/ig5-dash') served by Antigravity SidecarApp
 *   - 'mcp-app': Bridges fetch('/ig5-jobs', '/ig5-data') over SEP-1865 postMessage JSON-RPC (`ig5_workbench_data`)
 */
export function buildFullWorkbenchHtml({ mode = 'sidecar', clientJsPath = path.join(ROOT, 'client.js') } = {}) {
  // Escape `</script` inside client.js so inline <script> never terminates prematurely
  const rawClientJs = fs.readFileSync(clientJsPath, 'utf8').replace(/<\/script/gi, '<\\/script');
  const isMcpApp = mode === 'mcp-app';

  return `<!DOCTYPE html>
<html lang="zh-CN" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>IG5 逆向工作台 · 无限五代</title>
${mode === 'sidecar' ? '<script src="/preload.js"></script>' : ''}
<style>
  :root {
    --dsw-alias-bg-module-platform: var(--color-background-primary, #090b10);
    --dsw-alias-bg-layer-1: var(--color-background-secondary, rgba(16, 20, 28, 0.66));
    --dsw-alias-bg-layer-2: var(--color-background-tertiary, rgba(24, 30, 42, 0.54));
    --dsw-alias-bg-layer-3: rgba(36, 44, 60, 0.58);
    --dsw-alias-label-primary: var(--color-text-primary, #f4f6fa);
    --dsw-alias-label-secondary: var(--color-text-secondary, #9aa4b6);
    --dsw-alias-label-tertiary: #647084;
    --dsw-alias-border-l1: var(--color-border-primary, rgba(255, 255, 255, 0.065));
    --dsw-alias-border-l2: var(--color-border-primary, rgba(255, 255, 255, 0.11));
    --dsw-alias-brand-primary: var(--color-ring-info, #bae6fd);
    --dsw-alias-state-success-primary: var(--color-text-success, #6ee7b7);
    --dsw-alias-state-warn-primary: var(--color-text-warning, #fde68a);
    --dsw-alias-state-error-primary: var(--color-text-danger, #fda4af);
  }
  :root[data-theme="light"] {
    --dsw-alias-bg-module-platform: #f4f7fb;
    --dsw-alias-bg-layer-1: rgba(255, 255, 255, 0.78);
    --dsw-alias-bg-layer-2: rgba(241, 245, 250, 0.72);
    --dsw-alias-bg-layer-3: rgba(226, 232, 240, 0.75);
    --dsw-alias-label-primary: #0f172a;
    --dsw-alias-label-secondary: #475569;
    --dsw-alias-label-tertiary: #64748b;
    --dsw-alias-border-l1: rgba(15, 23, 42, 0.07);
    --dsw-alias-border-l2: rgba(15, 23, 42, 0.12);
    --dsw-alias-brand-primary: #0284c7;
    --dsw-alias-state-success-primary: #059669;
    --dsw-alias-state-warn-primary: #d97706;
    --dsw-alias-state-error-primary: #e11d48;
  }
  html, body {
    margin: 0;
    padding: 0;
    height: 100%;
    background: radial-gradient(ellipse 90% 60% at 50% -10%, rgba(186, 230, 253, 0.075), transparent 65%),
                radial-gradient(ellipse 60% 45% at 85% 100%, rgba(148, 163, 184, 0.055), transparent 60%),
                var(--dsw-alias-bg-module-platform);
    color: var(--dsw-alias-label-primary);
  }
  :root[data-theme="light"] body {
    background: radial-gradient(ellipse 90% 60% at 50% -10%, rgba(186, 230, 253, 0.35), transparent 65%),
                var(--dsw-alias-bg-module-platform);
  }
  #ig5-frost-bg {
    position: fixed;
    inset: 0;
    width: 100vw;
    height: 100vh;
    pointer-events: none;
    z-index: 0;
  }
  #ig5-app-mount {
    position: relative;
    z-index: 1;
    height: 100vh;
    overflow: auto;
  }
  #ig5-snow-canvas {
    position: fixed;
    inset: 0;
    width: 100vw;
    height: 100vh;
    pointer-events: none;
    z-index: 50;
  }
  .ig5-toast {
    position: fixed;
    bottom: 16px;
    right: 16px;
    z-index: 9999;
    background: #0f172a;
    color: #f8fafc;
    border: 1px solid #38bdf8;
    border-radius: 8px;
    padding: 8px 14px;
    font-size: 12px;
    box-shadow: 0 8px 24px rgba(0,0,0,0.35);
    max-width: 360px;
  }
</style>
</head>
<body>
<canvas id="ig5-frost-bg" aria-hidden="true"></canvas>
<div id="ig5-app-mount"></div>
<canvas id="ig5-snow-canvas" aria-hidden="true"></canvas>
<script>
(function initIg5WinterFrostAndSnow() {
  const bgCanvas = document.getElementById('ig5-frost-bg');
  const snowCanvas = document.getElementById('ig5-snow-canvas');
  if (!bgCanvas || !snowCanvas) return;
  const bgCtx = bgCanvas.getContext('2d');
  const ctx = snowCanvas.getContext('2d');
  if (!bgCtx || !ctx) return;

  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  let enabled = !reduceMotion;
  let w = 0, h = 0, dpr = 1;
  const COUNT = 78;
  const flakes = [];

  // Deterministic PRNG for elegant, reproducible winter frost tree branches
  function mulberry32(seed) {
    let a = seed >>> 0;
    return function () {
      a |= 0; a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function drawFrostBranches() {
    bgCtx.clearRect(0, 0, w, h);
    if (!enabled) return;
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    const branchRgb = isLight ? '100, 140, 180' : '196, 224, 248';
    const blossomRgb = isLight ? '56, 130, 200' : '232, 246, 255';
    const rand = mulberry32(20261206);

    function growBranch(x, y, len, angle, width, depth) {
      if (depth <= 0 || len < 6) return;
      const midX = x + Math.cos(angle) * (len * 0.52) + (rand() - 0.5) * len * 0.14;
      const midY = y + Math.sin(angle) * (len * 0.52) + (rand() - 0.5) * len * 0.14;
      const x2 = x + Math.cos(angle) * len;
      const y2 = y + Math.sin(angle) * len;

      bgCtx.beginPath();
      bgCtx.moveTo(x, y);
      bgCtx.quadraticCurveTo(midX, midY, x2, y2);
      const alpha = Math.min(0.32, 0.06 + depth * 0.045);
      bgCtx.strokeStyle = 'rgba(' + branchRgb + ',' + alpha.toFixed(3) + ')';
      bgCtx.lineWidth = width;
      bgCtx.lineCap = 'round';
      bgCtx.stroke();

      // Delicate crystalline frost buds on fine twigs
      if (depth <= 2 && rand() < 0.75) {
        const budR = 1.1 + rand() * 1.6;
        bgCtx.beginPath();
        bgCtx.arc(x2, y2, budR, 0, Math.PI * 2);
        bgCtx.fillStyle = 'rgba(' + blossomRgb + ',' + (0.24 + rand() * 0.24).toFixed(3) + ')';
        bgCtx.fill();
      }

      const subCount = depth > 3 ? 2 : (rand() < 0.65 ? 2 : 1);
      for (let i = 0; i < subCount; i++) {
        const spread = (i === 0 ? -1 : 1) * (0.26 + rand() * 0.34);
        const nextLen = len * (0.64 + rand() * 0.16);
        const startT = i === 0 ? 0.96 : (0.52 + rand() * 0.34);
        const sx = x + (x2 - x) * startT;
        const sy = y + (y2 - y) * startT;
        growBranch(sx, sy, nextLen, angle + spread, Math.max(0.55, width * 0.68), depth - 1);
      }
    }

    const scale = Math.max(0.75, Math.min(1.25, w / 1280));
    // Upper-left winter frost bough reaching gently inward
    growBranch(-12, 36 * scale, 96 * scale, 0.34, 2.8, 5);
    growBranch(-8, 128 * scale, 68 * scale, 0.16, 2.0, 4);
    // Upper-right winter frost bough reaching gently inward
    growBranch(w + 12, 28 * scale, 108 * scale, Math.PI - 0.32, 2.9, 5);
    growBranch(w + 10, 140 * scale, 72 * scale, Math.PI - 0.18, 2.0, 4);
    // Lower-right subtle frost twig
    growBranch(w + 10, h - 70 * scale, 82 * scale, Math.PI + 0.42, 2.2, 4);
  }

  function spawn(randomY) {
    const roll = Math.random();
    const kind = roll < 0.36 ? 'dendrite' : (roll < 0.65 ? 'star' : 'bokeh');
    return {
      x: Math.random() * (w || 1280),
      y: randomY ? Math.random() * (h || 800) : -20,
      r: kind === 'dendrite' ? (6.5 + Math.random() * 7.5) : (kind === 'star' ? (3.2 + Math.random() * 3.5) : (1.0 + Math.random() * 2.2)),
      vy: kind === 'dendrite' ? (0.28 + Math.random() * 0.42) : (0.22 + Math.random() * 0.58),
      vx: -0.18 + Math.random() * 0.36,
      swayAmp: 0.32 + Math.random() * 0.68,
      swayFreq: 0.005 + Math.random() * 0.009,
      phase: Math.random() * Math.PI * 2,
      rot: Math.random() * Math.PI,
      vrot: (Math.random() - 0.5) * 0.011,
      alpha: kind === 'dendrite' ? (0.28 + Math.random() * 0.32) : (kind === 'star' ? (0.24 + Math.random() * 0.3) : (0.16 + Math.random() * 0.34)),
      kind,
    };
  }

  function drawDendriteSnowflake(x, y, r, rot, color) {
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(rot);
    ctx.strokeStyle = color;
    ctx.lineCap = 'round';
    ctx.lineWidth = r > 10 ? 1.05 : 0.85;
    for (let i = 0; i < 6; i++) {
      ctx.rotate(Math.PI / 3);
      // Primary arm
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(0, -r);
      // Inner fern sub-branches
      ctx.moveTo(0, -r * 0.42);
      ctx.lineTo(r * 0.28, -r * 0.62);
      ctx.moveTo(0, -r * 0.42);
      ctx.lineTo(-r * 0.28, -r * 0.62);
      // Outer fern sub-branches
      ctx.moveTo(0, -r * 0.72);
      ctx.lineTo(r * 0.22, -r * 0.88);
      ctx.moveTo(0, -r * 0.72);
      ctx.lineTo(-r * 0.22, -r * 0.88);
      ctx.stroke();
    }
    // Soft luminous crystal core
    ctx.beginPath();
    ctx.arc(0, 0, Math.max(0.9, r * 0.12), 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    ctx.restore();
  }

  function drawStarCrystal(x, y, r, rot, color) {
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(rot);
    ctx.strokeStyle = color;
    ctx.lineWidth = 0.8;
    ctx.lineCap = 'round';
    for (let i = 0; i < 6; i++) {
      ctx.rotate(Math.PI / 3);
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(0, -r);
      ctx.moveTo(0, -r * 0.58);
      ctx.lineTo(r * 0.25, -r * 0.78);
      ctx.moveTo(0, -r * 0.58);
      ctx.lineTo(-r * 0.25, -r * 0.78);
      ctx.stroke();
    }
    ctx.restore();
  }

  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = window.innerWidth;
    h = window.innerHeight;
    for (const c of [bgCanvas, snowCanvas]) {
      c.width = Math.floor(w * dpr);
      c.height = Math.floor(h * dpr);
    }
    bgCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    drawFrostBranches();
  }

  resize();
  for (let i = 0; i < COUNT; i++) flakes.push(spawn(true));
  window.addEventListener('resize', resize);

  // Redraw frost branches when theme toggles
  let lastTheme = document.documentElement.getAttribute('data-theme');
  let t = 0;
  function frame() {
    ctx.clearRect(0, 0, w, h);
    const curTheme = document.documentElement.getAttribute('data-theme');
    if (curTheme !== lastTheme) {
      lastTheme = curTheme;
      drawFrostBranches();
    }
    if (enabled) {
      t += 1;
      const isLight = curTheme === 'light';
      const rgb = isLight ? '125, 168, 212' : '232, 246, 255';
      for (let i = 0; i < flakes.length; i++) {
        const f = flakes[i];
        f.y += f.vy;
        f.x += f.vx + Math.sin(t * f.swayFreq + f.phase) * f.swayAmp;
        f.rot += f.vrot;
        if (f.y > h + 22 || f.x < -26 || f.x > w + 26) {
          flakes[i] = spawn(false);
          continue;
        }
        const color = 'rgba(' + rgb + ',' + f.alpha.toFixed(3) + ')';
        if (f.kind === 'dendrite') {
          drawDendriteSnowflake(f.x, f.y, f.r, f.rot, color);
        } else if (f.kind === 'star') {
          drawStarCrystal(f.x, f.y, f.r, f.rot, color);
        } else {
          ctx.beginPath();
          ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
          ctx.fillStyle = color;
          ctx.fill();
        }
      }
    }
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);

  window.__ig5SnowEnabled = function () { return enabled; };
  window.__ig5ToggleSnow = function () {
    enabled = !enabled;
    drawFrostBranches();
    if (!enabled) ctx.clearRect(0, 0, w, h);
    return enabled;
  };
})();
</script>
<script>
(function () {
  const IS_MCP_APP = ${isMcpApp ? 'true' : 'false'};
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const PRESERVE_ATTR_CASE = new Set([
    'viewBox', 'preserveAspectRatio', 'refX', 'refY', 'markerWidth', 'markerHeight', 'markerUnits', 'orient'
  ]);
  const EVENT_MAP = {
    onClick: 'click',
    onDoubleClick: 'dblclick',
    onKeyDown: 'keydown',
    onPointerDown: 'pointerdown',
    onPointerMove: 'pointermove',
    onPointerUp: 'pointerup',
    onPointerCancel: 'pointercancel',
  };

  function showToast(msg) {
    let el = document.getElementById('ig5-host-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'ig5-host-toast';
      el.className = 'ig5-toast';
      document.body.appendChild(el);
    }
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(el.__t);
    el.__t = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  // ── Optional SEP-1865 MCP Apps postMessage transport (when mode === 'mcp-app') ──
  let rpcId = 1;
  const pendingRpc = new Map();
  let mcpHostCapabilities = {};
  let externalFocusSetter = null;

  function postHost(msg) {
    if (window.parent && window.parent !== window) window.parent.postMessage(msg, '*');
  }
  function mcpRequest(method, params) {
    const id = rpcId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { pendingRpc.delete(id); reject(new Error('MCP App RPC timeout: ' + method)); }, 45000);
      pendingRpc.set(id, { resolve, reject, timer });
      postHost({ jsonrpc: '2.0', id, method, params });
    });
  }

  if (IS_MCP_APP) {
    window.addEventListener('message', (ev) => {
      const m = ev.data;
      if (!m || typeof m !== 'object' || m.jsonrpc !== '2.0') return;
      if (m.id !== undefined && (m.result !== undefined || m.error !== undefined)) {
        const p = pendingRpc.get(m.id);
        if (p) {
          clearTimeout(p.timer);
          pendingRpc.delete(m.id);
          if (m.error) p.reject(new Error(m.error.message || 'MCP error'));
          else p.resolve(m.result);
        }
        return;
      }
      if (m.method === 'ping') {
        postHost({ jsonrpc: '2.0', id: m.id, result: {} });
        return;
      }
      if (m.method === 'ui/notifications/host-context-changed' && m.params) {
        if (m.params.theme) document.documentElement.dataset.theme = m.params.theme;
        const vars = m.params.styles && m.params.styles.variables;
        if (vars) for (const [k, v] of Object.entries(vars)) if (k.startsWith('--')) document.documentElement.style.setProperty(k, v);
      }
      if (m.method === 'ui/notifications/tool-result' && m.params && m.params.structuredContent) {
        const sc = m.params.structuredContent;
        if (sc.selected && sc.selected.target && sc.selected.ea && externalFocusSetter) {
          externalFocusSetter(JSON.stringify({
            v: 1,
            engine: sc.selected.engine || 'reverse',
            target: sc.selected.target,
            ea: sc.selected.ea,
            name: sc.selected.name || '',
          }));
        }
      }
    });

    const nativeFetch = window.fetch ? window.fetch.bind(window) : null;
    window.fetch = async function (url, init) {
      const str = String(url || '');
      if (str.startsWith('/ig5-jobs')) {
        const res = await mcpRequest('tools/call', { name: 'ig5_workbench_data', arguments: { route: 'jobs', query: {} } });
        const body = res && res.structuredContent ? res.structuredContent : {};
        return { ok: true, status: 200, json: async () => body };
      }
      if (str.startsWith('/ig5-data')) {
        const u = new URL(str, 'http://ig5.local');
        const query = {};
        u.searchParams.forEach((v, k) => { query[k] = v; });
        const res = await mcpRequest('tools/call', { name: 'ig5_workbench_data', arguments: { route: 'data', query } });
        const body = res && res.structuredContent ? res.structuredContent : {};
        const status = body && body.error ? 400 : 200;
        return { ok: status === 200, status, json: async () => body };
      }
      if (str.startsWith('/ig5-dash')) {
        const res = await mcpRequest('tools/call', { name: 'ig5_workbench_data', arguments: { route: 'dash', query: {} } });
        const body = res && res.structuredContent ? res.structuredContent : { calls: 0, errors: 0, last: null };
        return { ok: true, status: 200, json: async () => body };
      }
      if (str.startsWith('/ig5-action')) {
        let payload = {};
        try { payload = init && init.body ? JSON.parse(String(init.body)) : {}; } catch {}
        const res = await mcpRequest('tools/call', { name: 'ig5_workbench_data', arguments: { route: 'action', query: payload } });
        const body = res && res.structuredContent ? res.structuredContent : { ok: false, error: 'Empty response' };
        return { ok: Boolean(body && body.ok !== false), status: 200, json: async () => body };
      }
      if (str.startsWith('/ig5-diag')) {
        return { ok: true, status: 200, text: async () => 'ok', json: async () => ({ ok: true }) };
      }
      if (nativeFetch) return nativeFetch(url, init);
      throw new Error('Blocked external fetch: ' + str);
    };
  } else {
    const rawFetch = window.fetch ? window.fetch.bind(window) : null;
    if (rawFetch) {
      window.fetch = function (url, init) {
        if (window.sidecar && typeof window.sidecar.fetch === 'function' && String(url || '').startsWith('/')) {
          return window.sidecar.fetch(url, init);
        }
        return rawFetch(url, init);
      };
    }
  }

  // ── Clean-room lightweight React 18 Hooks + VDOM + SVG Reconciler ──
  const TEXT_TYPE = Symbol('TEXT');
  let activeFiber = null;
  let hookIdx = 0;
  let postCommitEffects = [];
  let renderScheduled = false;
  let rootFiber = null;
  let rootContainer = null;
  let rootVNode = null;

  function sameDeps(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i += 1) if (!Object.is(a[i], b[i])) return false;
    return true;
  }

  function flattenChildren(raw, out) {
    for (let i = 0; i < raw.length; i += 1) {
      const item = raw[i];
      if (Array.isArray(item)) flattenChildren(item, out);
      else if (item === null || item === undefined || item === false || item === true) continue;
      else if (typeof item === 'object' && item.__vnode) out.push(item);
      else out.push({ __vnode: true, type: TEXT_TYPE, key: null, props: { nodeValue: String(item) }, children: [] });
    }
  }

  const ReactShim = {
    createElement(type, props, ...rest) {
      const p = Object.assign({}, props || {});
      const key = p.key !== undefined && p.key !== null ? String(p.key) : null;
      delete p.key;
      const children = [];
      flattenChildren(rest, children);
      return { __vnode: true, type, key, props: p, children };
    },
    useState(initial) {
      const fiber = activeFiber;
      const idx = hookIdx++;
      if (idx >= fiber.hooks.length) {
        fiber.hooks.push({ state: typeof initial === 'function' ? initial() : initial });
      }
      const cell = fiber.hooks[idx];
      const setter = (next) => {
        const val = typeof next === 'function' ? next(cell.state) : next;
        if (!Object.is(val, cell.state)) {
          cell.state = val;
          scheduleRender();
        }
      };
      return [cell.state, setter];
    },
    useRef(initial) {
      const fiber = activeFiber;
      const idx = hookIdx++;
      if (idx >= fiber.hooks.length) {
        fiber.hooks.push({ current: initial });
      }
      return fiber.hooks[idx];
    },
    useMemo(factory, deps) {
      const fiber = activeFiber;
      const idx = hookIdx++;
      const prev = fiber.hooks[idx];
      if (!prev || !sameDeps(prev.deps, deps)) {
        const value = factory();
        fiber.hooks[idx] = { deps, value };
        return value;
      }
      return prev.value;
    },
    useEffect(fn, deps) {
      const fiber = activeFiber;
      const idx = hookIdx++;
      const prev = fiber.hooks[idx];
      if (!prev || !deps || !sameDeps(prev.deps, deps)) {
        const record = { deps, cleanup: prev ? prev.cleanup : null, fn };
        fiber.hooks[idx] = record;
        postCommitEffects.push(() => {
          if (typeof record.cleanup === 'function') {
            try { record.cleanup(); } catch {}
          }
          record.cleanup = fn() || null;
        });
      }
    },
  };

  function unmountFiber(fiber) {
    if (!fiber) return;
    if (fiber.hooks) {
      for (const h of fiber.hooks) {
        if (h && typeof h.cleanup === 'function') {
          try { h.cleanup(); } catch {}
          h.cleanup = null;
        }
      }
    }
    if (fiber.props && fiber.props.ref && typeof fiber.props.ref === 'object') {
      fiber.props.ref.current = null;
    }
    if (fiber.child) unmountFiber(fiber.child);
    if (fiber.children) for (const c of fiber.children) unmountFiber(c);
  }

  function getFirstDom(fiber) {
    if (!fiber) return null;
    if (fiber.dom) return fiber.dom;
    if (fiber.child) return getFirstDom(fiber.child);
    return null;
  }

  function removeFiberDom(parentDom, fiber) {
    if (!fiber) return;
    const dom = getFirstDom(fiber);
    unmountFiber(fiber);
    if (dom && dom.parentNode === parentDom) parentDom.removeChild(dom);
  }

  function toAttrName(k, isSvg) {
    if (k === 'className') return 'class';
    if (k === 'htmlFor') return 'for';
    if (k === 'tabIndex') return 'tabindex';
    if (k === 'colSpan') return 'colspan';
    if (k === 'rowSpan') return 'rowspan';
    if (isSvg && !PRESERVE_ATTR_CASE.has(k) && /[A-Z]/.test(k) && !k.startsWith('data-') && !k.startsWith('aria-')) {
      return k.replace(/[A-Z]/g, m => '-' + m.toLowerCase());
    }
    return k;
  }

  function updateDomProps(dom, oldProps, newProps, isSvg, tag) {
    const prev = oldProps || {};
    const next = newProps || {};
    dom.__handlers = dom.__handlers || {};
    dom.__bound = dom.__bound || {};

    for (const k of Object.keys(prev)) {
      if (k in next || k === 'children' || k === 'ref') continue;
      if (k === 'style') { dom.removeAttribute('style'); continue; }
      if (k in EVENT_MAP || k === 'onChange') {
        dom.__handlers[k] = null;
        continue;
      }
      dom.removeAttribute(toAttrName(k, isSvg));
    }

    for (const [k, v] of Object.entries(next)) {
      if (k === 'children') continue;
      if (k === 'ref') {
        if (v && typeof v === 'object') v.current = dom;
        else if (typeof v === 'function') v(dom);
        continue;
      }
      if (k === 'style') {
        if (typeof v === 'string') {
          dom.style.cssText = v;
        } else if (v && typeof v === 'object') {
          const prevStyle = prev.style && typeof prev.style === 'object' ? prev.style : {};
          for (const sk of Object.keys(prevStyle)) {
            if (!(sk in v)) dom.style[sk] = '';
          }
          for (const [sk, sv] of Object.entries(v)) {
            if (sv === null || sv === undefined) dom.style[sk] = '';
            else if (typeof sv === 'number' && !/^(opacity|zIndex|fontWeight|lineHeight|flex|flexGrow|flexShrink|order)$/.test(sk)) {
              dom.style[sk] = sv + 'px';
            } else {
              dom.style[sk] = String(sv);
            }
          }
        }
        continue;
      }
      if (k === 'onChange') {
        dom.__handlers.onChange = v;
        const evType = (tag === 'select' || next.type === 'checkbox' || next.type === 'radio') ? 'change' : 'input';
        if (!dom.__bound[evType]) {
          dom.__bound[evType] = true;
          dom.addEventListener(evType, (e) => {
            if (typeof dom.__handlers.onChange === 'function') {
              dom.__handlers.onChange(e);
            }
          });
        }
        continue;
      }
      if (k in EVENT_MAP) {
        dom.__handlers[k] = v;
        const evType = EVENT_MAP[k];
        if (!dom.__bound[evType]) {
          dom.__bound[evType] = true;
          dom.addEventListener(evType, (e) => {
            if (typeof dom.__handlers[k] === 'function') {
              dom.__handlers[k](e);
            }
          });
        }
        continue;
      }
      if (!isSvg && (k === 'value' || k === 'checked' || k === 'disabled' || k === 'readOnly' || k === 'selected')) {
        const normalized = (k === 'value') ? (v ?? '') : Boolean(v);
        if (dom[k] !== normalized) dom[k] = normalized;
        continue;
      }
      if (v === false || v === null || v === undefined) {
        dom.removeAttribute(toAttrName(k, isSvg));
      } else {
        const attr = toAttrName(k, isSvg);
        const strVal = v === true && !k.startsWith('aria-') ? '' : String(v);
        if (dom.getAttribute(attr) !== strVal) dom.setAttribute(attr, strVal);
      }
    }
  }

  function reconcile(parentDom, oldFiber, vnode, isSvg, anchorDom = null) {
    if (vnode === null || vnode === undefined || vnode === false || vnode === true) {
      if (oldFiber) removeFiberDom(parentDom, oldFiber);
      return null;
    }

    const sameTypeAndKey = oldFiber && oldFiber.type === vnode.type && oldFiber.key === vnode.key;
    if (oldFiber && !sameTypeAndKey) {
      removeFiberDom(parentDom, oldFiber);
      oldFiber = null;
    }

    // Functional Component
    if (typeof vnode.type === 'function') {
      const fiber = oldFiber || { type: vnode.type, key: vnode.key, hooks: [], child: null, dom: null };
      fiber.props = vnode.props;
      const prevActive = activeFiber;
      const prevIdx = hookIdx;
      activeFiber = fiber;
      hookIdx = 0;
      let rendered;
      try {
        rendered = vnode.type(vnode.props);
      } finally {
        activeFiber = prevActive;
        hookIdx = prevIdx;
      }
      if (rendered !== null && rendered !== undefined && rendered !== false && rendered !== true && !rendered.__vnode) {
        rendered = { __vnode: true, type: TEXT_TYPE, key: null, props: { nodeValue: String(rendered) }, children: [] };
      }
      fiber.child = reconcile(parentDom, fiber.child, rendered, isSvg, anchorDom);
      return fiber;
    }

    // Text Node
    if (vnode.type === TEXT_TYPE) {
      if (oldFiber && oldFiber.dom) {
        if (oldFiber.dom.nodeValue !== vnode.props.nodeValue) {
          oldFiber.dom.nodeValue = vnode.props.nodeValue;
        }
        oldFiber.props = vnode.props;
        return oldFiber;
      }
      const dom = document.createTextNode(vnode.props.nodeValue);
      parentDom.insertBefore(dom, anchorDom);
      return { type: TEXT_TYPE, key: vnode.key, props: vnode.props, dom, children: [] };
    }

    // Host Element (HTML or SVG)
    const nextIsSvg = isSvg || vnode.type === 'svg';
    let dom = oldFiber ? oldFiber.dom : null;
    if (!dom) {
      dom = nextIsSvg ? document.createElementNS(SVG_NS, vnode.type) : document.createElement(vnode.type);
      parentDom.insertBefore(dom, anchorDom);
    } else if (anchorDom !== undefined && dom.parentNode === parentDom) {
      // Maintain ordering when keyed lists reorder
    }

    const oldChildren = oldFiber ? (oldFiber.children || []) : [];
    const newVChildren = vnode.children || [];
    const oldByKey = new Map();
    const unkeyedOld = [];
    for (let i = 0; i < oldChildren.length; i += 1) {
      const c = oldChildren[i];
      if (!c) continue;
      if (c.key !== null) oldByKey.set(c.key, c);
      else unkeyedOld.push({ idx: i, fiber: c, used: false });
    }

    const nextChildren = new Array(newVChildren.length);
    let unkeyedCursor = 0;
    for (let i = 0; i < newVChildren.length; i += 1) {
      const childVNode = newVChildren[i];
      let matched = null;
      if (childVNode && childVNode.key !== null) {
        matched = oldByKey.get(childVNode.key) || null;
        if (matched) oldByKey.delete(childVNode.key);
      } else {
        while (unkeyedCursor < unkeyedOld.length && unkeyedOld[unkeyedCursor].used) unkeyedCursor += 1;
        if (unkeyedCursor < unkeyedOld.length) {
          matched = unkeyedOld[unkeyedCursor].fiber;
          unkeyedOld[unkeyedCursor].used = true;
          unkeyedCursor += 1;
        }
      }
      nextChildren[i] = reconcile(dom, matched, childVNode, nextIsSvg, null);
    }

    // Remove unused old children
    for (const leftover of oldByKey.values()) removeFiberDom(dom, leftover);
    for (const u of unkeyedOld) if (!u.used) removeFiberDom(dom, u.fiber);

    // Ensure exact DOM child order matches nextChildren
    let expectedDomIdx = 0;
    for (let i = 0; i < nextChildren.length; i += 1) {
      const childDom = getFirstDom(nextChildren[i]);
      if (!childDom) continue;
      const currentAtIdx = dom.childNodes[expectedDomIdx];
      if (currentAtIdx !== childDom) {
        dom.insertBefore(childDom, currentAtIdx || null);
      }
      expectedDomIdx += 1;
    }

    // Apply props AFTER children exist (critical for <select value="..."> matching <option> children!)
    updateDomProps(dom, oldFiber ? oldFiber.props : null, vnode.props, nextIsSvg, vnode.type);

    return {
      type: vnode.type,
      key: vnode.key,
      props: vnode.props,
      dom,
      children: nextChildren,
    };
  }

  function commitRoot() {
    renderScheduled = false;
    if (!rootContainer || !rootVNode) return;
    const effects = [];
    postCommitEffects = effects;
    rootFiber = reconcile(rootContainer, rootFiber, rootVNode, false, null);
    postCommitEffects = [];
    for (const run of effects) {
      try { run(); } catch (err) { console.error('[IG5 UI effect]', err); }
    }
  }

  function scheduleRender() {
    if (renderScheduled) return;
    renderScheduled = true;
    queueMicrotask(commitRoot);
  }

  // Provide window.__ModuleLoader__ before executing unmodified client.js
  let loadedClientModule = null;
  window.__ModuleLoader__ = {
    load(spec) {
      loadedClientModule = spec.factory((modName) => {
        if (modName === 'react') return ReactShim;
        throw new Error('Unexpected module require: ' + modName);
      });
    },
  };

  window.__IG5_MOUNT__ = function () {
    if (!loadedClientModule || !loadedClientModule.__test || !loadedClientModule.__test.Workbench) {
      document.getElementById('ig5-app-mount').textContent = 'IG5 Workbench failed to initialize.';
      return;
    }
    const Workbench = loadedClientModule.__test.Workbench;

    // Host wrapper supplying live dash projection + draft insertion (clipboard / MCP message)
    function HostApp() {
      const dashPair = ReactShim.useState({ calls: 0, errors: 0, last: null, running: null });
      const dash = dashPair[0], setDash = dashPair[1];
      const viewReqPair = ReactShim.useState(null);
      const viewReq = viewReqPair[0], setViewReq = viewReqPair[1];
      externalFocusSetter = (focusJson) => setViewReq({ view: 'ig5', focus: focusJson });

      ReactShim.useEffect(() => {
        let alive = true;
        async function pollDash() {
          try {
            const r = await fetch('/ig5-dash');
            if (r.ok) {
              const d = await r.json();
              if (alive && d) setDash(d);
            }
          } catch {}
        }
        pollDash();
        const t = setInterval(pollDash, 3500);
        return () => { alive = false; clearInterval(t); };
      }, []);

      const inputActions = {
        captureInsertion() { return { ok: true }; },
        insertText(text) {
          const clean = String(text || '').trim();
          if (IS_MCP_APP && mcpHostCapabilities && mcpHostCapabilities.updateModelContext) {
            mcpRequest('ui/update-model-context', { content: [{ type: 'text', text: clean }] }).catch(() => {});
            showToast('已附加到下一条 Agent 消息上下文（并已复制到剪贴板）');
          } else {
            showToast('草稿已复制到剪贴板，可直接粘贴到对话框发送');
          }
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(clean).catch(() => {});
          }
          return true;
        },
        persistDraft() {},
      };

      return ReactShim.createElement(Workbench, {
        inputActions,
        viewRequest: viewReq,
        completeViewRequest: () => setViewReq(null),
        useProjection: (name) => (name === 'ig5dash' ? dash : null),
      });
    }

    rootContainer = document.getElementById('ig5-app-mount');
    rootVNode = ReactShim.createElement(HostApp, {});
    commitRoot();
  };

  if (IS_MCP_APP) {
    (async function bootMcpApp() {
      try {
        const initRes = await mcpRequest('ui/initialize', {
          protocolVersion: '2026-01-26',
          appInfo: { name: 'IG5 Workbench', version: '1.5.0' },
          appCapabilities: {},
        });
        if (initRes) {
          mcpHostCapabilities = initRes.hostCapabilities || {};
          if (initRes.hostContext && initRes.hostContext.theme) {
            document.documentElement.dataset.theme = initRes.hostContext.theme;
          }
          const vars = initRes.hostContext && initRes.hostContext.styles && initRes.hostContext.styles.variables;
          if (vars) for (const [k, v] of Object.entries(vars)) if (k.startsWith('--')) document.documentElement.style.setProperty(k, v);
        }
        postHost({ jsonrpc: '2.0', method: 'ui/notifications/initialized', params: {} });
      } catch {}
      window.__IG5_MOUNT__();
    })();
  }
})();
</script>
<script>
${rawClientJs}
</script>
<script>
if (!${isMcpApp ? 'true' : 'false'}) {
  window.__IG5_MOUNT__();
}
</script>
</body>
</html>`;
}
