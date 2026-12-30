(() => {
  try {
    /* 无限五代 (dsh-infinite-gen-5) v1.7.2 一核五端 Pro RE IDE 逆向工程工作台
       视觉系统深度对齐专业逆向 IDE（IDA / Binary Ninja / ImHex）与多宿主原生主题（DSH / Antigravity / MCP）：
       - 全量采用自适应 CSS 变量 tokens (--dsw-alias-*, --ds-*, tabular-nums) + 赛博网格 CFG 拓扑画布
       - Pro 卡片容器 (.ig5-card)、顶边高亮统计磁贴 (.ig5-stat)、霓虹胶囊导航栏 (.ig5-kinds / .ig5-gran-btn)
       - 全自动快捷控制栏 (.ig5-action-bar)：一键载入样本、重命名/注释、补丁撤销导出、无头 x64dbg 调试控制
       - 零注入 C/ASM 双栏语法高亮 (.ig5-tok-*) + SVG 控制流图 (CFG) + ImHex 字节检视 + 熵光谱条 + Unpack Studio */
    window.__ModuleLoader__.load({
      id: "dsh-infinite-gen-5",
      factory: (require) => {
        var module = { exports: {} };
        var exports = module.exports;
        Object.defineProperty(exports, Symbol.toStringTag, { value: "Module" });

        var react = require("react");
        var el = react.createElement;

        var inject = ["slots", "uiConversation"];
        var PLUGIN_ID = "dsh-infinite-gen-5";
        var PANEL_ID = "ig5-workbench-panel";
        var VERSION = "1.7.2";
        var PROJECT_URL = "https://github.com/Minglink/dsh-infinite-gen-5";
        var WORKBENCH_TAB_LABEL = "IG5 逆向工作台";
        var IG5_FOCUS_KIND = "ig5";

        /* ── 诊断回路 ── */
        var DIAG = [];
        var flushTimer = null;
        function diag(tag, detail) {
          DIAG.push({
            t: new Date().toISOString().slice(11, 23),
            tag: tag,
            detail: detail === undefined || detail === null ? "" : String(detail).slice(0, 900),
          });
          if (!flushTimer) flushTimer = setTimeout(flushDiag, 1200);
        }
        function flushDiag() {
          flushTimer = null;
          if (!DIAG.length) return;
          var payload = JSON.stringify({ v: VERSION, href: String(location.href).slice(0, 120), events: DIAG });
          DIAG = [];
          try {
            if (typeof fetch === "function") {
              fetch("/ig5-diag", { method: "POST", headers: { "content-type": "application/json" }, body: payload })
                .catch(function () {});
            }
          } catch (e) {}
        }

        /* ── 原生视觉设计系统 (Aligned with dsh-context & DeepSeek Harness Native Tokens) ── */
        var CSS = `
/* 根工作台容器 */
.ig5-root {
  box-sizing: border-box;
  min-width: 0;
  container-type: inline-size;
  height: 100%;
  color: var(--dsw-alias-label-primary, #e2e8f0);
  padding: 16px 20px 32px;
  font-size: 13px;
  overflow-y: auto;
  overflow-x: hidden;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  line-height: 1.5;
  background: var(--dsw-alias-bg-module-platform, transparent);
}
.ig5-mono {
  font-family: var(--ds-font-family-code, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  font-variant-numeric: tabular-nums;
}

/* 布局列 */
.ig5-cols {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 12px;
}
.ig5-col {
  display: flex;
  flex-direction: column;
}
.ig5-functions-list { flex: 0 0 380px; width: 380px; margin-bottom: 0; }
.ig5-functions-detail { flex: 1 1 0%; min-width: 360px; margin-bottom: 0; }
.ig5-mobile-only { display: none; }
.ig5-environment { overflow-wrap: anywhere; }

/* 原生卡片容器 (Antigravity Frost 极简通透毛玻璃) */
.ig5-card {
  background: var(--dsw-alias-bg-layer-1, rgba(16, 20, 28, 0.66));
  backdrop-filter: blur(18px) saturate(140%);
  -webkit-backdrop-filter: blur(18px) saturate(140%);
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.1));
  border-radius: 14px;
  margin-bottom: 12px;
  padding: 14px 16px;
  box-sizing: border-box;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05), 0 8px 28px rgba(0, 0, 0, 0.24);
  transition: border-color .22s ease, box-shadow .22s ease;
}
.ig5-card:hover {
  border-color: color-mix(in srgb, var(--dsw-alias-brand-primary, #bae6fd) 24%, var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.12)));
}
.ig5-root::-webkit-scrollbar, .ig5-table-wrap::-webkit-scrollbar, .ig5-code-box::-webkit-scrollbar {
  width: 7px;
  height: 7px;
}
.ig5-root::-webkit-scrollbar-thumb, .ig5-table-wrap::-webkit-scrollbar-thumb, .ig5-code-box::-webkit-scrollbar-thumb {
  background: color-mix(in srgb, var(--dsw-alias-label-secondary, #94a3b8) 32%, transparent);
  border-radius: 999px;
}
.ig5-root::-webkit-scrollbar-thumb:hover, .ig5-table-wrap::-webkit-scrollbar-thumb:hover, .ig5-code-box::-webkit-scrollbar-thumb:hover {
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 55%, transparent);
}
.ig5-card-title {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 12px;
}
.ig5-card-title-text {
  font-size: 13px;
  font-weight: 600;
  color: var(--dsw-alias-label-primary, #e2e8f0);
  display: flex;
  align-items: center;
  gap: 8px;
}
.ig5-card-sub {
  color: var(--dsw-alias-label-secondary, #94a3b8);
  font-size: 12px;
  font-weight: 400;
}
.ig5-project-link {
  display: inline-flex;
  align-items: center;
  min-height: 28px;
  padding: 3px 9px;
  color: var(--dsw-alias-label-secondary, #94a3b8);
  background: transparent;
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.12));
  border-radius: 999px;
  font-size: 12px;
  line-height: 1.4;
  text-decoration: none;
  white-space: nowrap;
  box-sizing: border-box;
  transition: color var(--ds-transition-duration, .2s) var(--ds-ease-in-out, ease-in-out), border-color var(--ds-transition-duration, .2s) var(--ds-ease-in-out, ease-in-out), background var(--ds-transition-duration, .2s) var(--ds-ease-in-out, ease-in-out);
}
.ig5-project-link:hover, .ig5-project-link:focus-visible {
  color: var(--dsw-alias-label-primary, #e2e8f0);
  border-color: var(--dsw-alias-brand-primary, #60a5fa);
  background: var(--dsw-alias-bg-layer-2, rgba(255, 255, 255, 0.05));
  outline: none;
}

/* 统计磁贴栅格 (Antigravity Frost 静谧磨砂磁贴) */
.ig5-stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(144px, 1fr));
  gap: 8px;
}
.ig5-stat {
  background: var(--dsw-alias-bg-layer-2, rgba(24, 30, 42, 0.52));
  border: 1px solid var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.07));
  border-radius: 10px;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  padding: 10px 12px;
  display: flex;
  box-sizing: border-box;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.035);
  transition: border-color .2s ease, background-color .2s ease;
}
.ig5-stat:hover {
  border-color: rgba(255, 255, 255, 0.16);
  background: color-mix(in srgb, rgba(255, 255, 255, 0.04) 100%, var(--dsw-alias-bg-layer-2, rgba(24, 30, 42, 0.52)));
}
.ig5-stat-label {
  color: var(--dsw-alias-label-secondary, #9aa4b6);
  white-space: nowrap;
  text-overflow: ellipsis;
  font-size: 10.5px;
  font-weight: 500;
  letter-spacing: 0.03em;
  overflow: hidden;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.ig5-stat-value {
  color: var(--dsw-alias-label-primary, #f4f6fa);
  white-space: nowrap;
  text-overflow: ellipsis;
  font-size: 15.5px;
  font-weight: 600;
  overflow: hidden;
  font-variant-numeric: tabular-nums;
  line-height: 1.3;
}
.ig5-stat-sub {
  color: var(--dsw-alias-label-tertiary, #647084);
  white-space: nowrap;
  text-overflow: ellipsis;
  font-size: 11px;
  overflow: hidden;
  font-variant-numeric: tabular-nums;
}

/* 分段胶囊选择器 (极简银霜导航) */
.ig5-kinds {
  background: var(--dsw-alias-bg-layer-2, rgba(24, 30, 42, 0.54));
  border: 1px solid var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.08));
  border-radius: 10px;
  gap: 3px;
  padding: 3px;
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
}
.ig5-gran-btn {
  color: var(--dsw-alias-label-secondary, #9aa4b6);
  cursor: pointer;
  transition: color .18s ease, background-color .18s ease, border-color .18s ease;
  background: transparent;
  border: 1px solid transparent;
  border-radius: 7px;
  padding: 5px 11px;
  font-family: inherit;
  font-size: 12px;
  line-height: 1.25;
  font-weight: 500;
  display: inline-flex;
  align-items: center;
  gap: 5px;
}
.ig5-gran-btn:hover {
  color: var(--dsw-alias-label-primary, #f4f6fa);
  background: rgba(255, 255, 255, 0.05);
}
.ig5-gran-on, .ig5-gran-on:hover {
  background: rgba(226, 242, 255, 0.13);
  border-color: rgba(226, 242, 255, 0.24);
  color: var(--dsw-alias-label-primary, #f8fafc);
  font-weight: 600;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.14);
}
.ig5-kind-n {
  font-variant-numeric: tabular-nums;
  opacity: .7;
  margin-left: 2px;
  font-size: 11px;
}
.ig5-gran-on .ig5-kind-n {
  opacity: .95;
}

/* 输入框与下拉选择框 */
.ig5-input {
  background: var(--dsw-alias-bg-layer-2, rgba(255, 255, 255, 0.05));
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.12));
  border-radius: 6px;
  padding: 5px 10px;
  font-size: 12px;
  color: var(--dsw-alias-label-primary, #e2e8f0);
  outline: none;
  box-sizing: border-box;
  transition: border-color var(--ds-transition-duration, .2s) var(--ds-ease-in-out, ease-in-out);
}
.ig5-input:focus, .ig5-select:focus {
  border-color: var(--dsw-alias-brand-primary, #38bdf8);
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 22%, transparent);
}
.ig5-select {
  background: var(--dsw-alias-bg-layer-2, rgba(255, 255, 255, 0.05));
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.12));
  border-radius: 6px;
  padding: 4px 8px;
  font-size: 12px;
  color: var(--dsw-alias-label-primary, #e2e8f0);
  outline: none;
  cursor: pointer;
  font-family: inherit;
}

/* 按钮 */
.ig5-btn {
  background: var(--dsw-alias-bg-layer-2, rgba(255, 255, 255, 0.05));
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.12));
  color: var(--dsw-alias-label-primary, #e2e8f0);
  border-radius: 6px;
  padding: 4px 11px;
  font-size: 12px;
  font-family: inherit;
  font-weight: 500;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
  flex-shrink: 0;
  transition: all var(--ds-transition-duration, .2s) var(--ds-ease-in-out, ease-in-out);
}
.ig5-btn:hover {
  background: var(--dsw-alias-interactive-bg-hover, rgba(255, 255, 255, 0.08));
  border-color: var(--dsw-alias-label-secondary, #94a3b8);
}
.ig5-btn:disabled {
  opacity: .4;
  cursor: not-allowed;
}
.ig5-btn-primary {
  background: rgba(226, 242, 255, 0.14);
  color: var(--dsw-alias-label-primary, #f8fafc);
  border-color: rgba(226, 242, 255, 0.28);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.15);
}
.ig5-btn-primary:hover {
  background: rgba(226, 242, 255, 0.22);
  border-color: rgba(226, 242, 255, 0.42);
}

/* 状态药丸与徽章 (.lc-detail-tag 对齐) */
.ig5-chip {
  background: var(--dsw-alias-bg-layer-2, rgba(255, 255, 255, 0.05));
  border: 1px solid var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.08));
  color: var(--dsw-alias-label-secondary, #94a3b8);
  border-radius: 4px;
  padding: 2px 7px;
  font-size: 11px;
  font-variant-numeric: tabular-nums;
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.ig5-chip.read {
  border-color: color-mix(in srgb, var(--dsw-alias-brand-primary, #3b82f6) 40%, transparent);
  color: var(--dsw-alias-brand-primary, #3b82f6);
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #3b82f6) 10%, transparent);
}
.ig5-chip.write {
  border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 40%, transparent);
  color: var(--dsw-alias-state-error-primary, #ef4444);
  background: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 10%, transparent);
}
.ig5-chip.warn {
  border-color: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #f59e0b) 40%, transparent);
  color: var(--dsw-alias-state-warn-primary, #f59e0b);
  background: color-mix(in srgb, var(--dsw-alias-state-warn-primary, #f59e0b) 10%, transparent);
}
.ig5-chip.success {
  border-color: color-mix(in srgb, var(--dsw-alias-state-success-primary, #10b981) 40%, transparent);
  color: var(--dsw-alias-state-success-primary, #10b981);
  background: color-mix(in srgb, var(--dsw-alias-state-success-primary, #10b981) 10%, transparent);
}

/* 原生表格容器 */
.ig5-table-wrap {
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.12));
  border-radius: 8px;
  overflow: auto;
  background: var(--dsw-alias-bg-layer-2, rgba(255, 255, 255, 0.05));
  max-height: 480px;
}
.ig5-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  text-align: left;
}
.ig5-table th {
  position: sticky;
  top: 0;
  background: color-mix(in srgb, var(--dsw-alias-bg-layer-1, #0d1322) 92%, transparent);
  backdrop-filter: blur(8px);
  z-index: 2;
  padding: 8px 12px;
  color: var(--dsw-alias-label-secondary, #94a3b8);
  font-weight: 600;
  letter-spacing: 0.02em;
  border-bottom: 1px solid var(--dsw-alias-border-l2, rgba(148, 163, 184, 0.16));
  font-size: 11px;
}
.ig5-table td {
  padding: 6px 12px;
  border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.08));
  color: var(--dsw-alias-label-primary, #e2e8f0);
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.ig5-table tr {
  cursor: pointer;
  transition: background-color var(--ds-transition-duration, .15s);
}
.ig5-table tr:hover {
  background-color: var(--dsw-alias-interactive-bg-hover, rgba(255, 255, 255, 0.04));
}
.ig5-table tr.selected {
  background-color: color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 15%, transparent);
  box-shadow: inset 2px 0 0 var(--dsw-alias-brand-primary, #38bdf8);
}

/* 伪代码与代码展示框 + C/ASM 实时语法着色 */
.ig5-code-box {
  background: var(--dsw-alias-bg-layer-2, rgba(8, 13, 24, 0.82));
  border: 1px solid var(--dsw-alias-border-l2, rgba(148, 163, 184, 0.16));
  border-radius: 8px;
  padding: 12px 14px;
  font-family: var(--ds-font-family-code, ui-monospace, SFMono-Regular, "Cascadia Code", Menlo, Monaco, Consolas, monospace);
  font-size: 12px;
  line-height: 1.68;
  color: var(--dsw-alias-label-primary, #e2e8f0);
  overflow: auto;
  white-space: pre;
  max-height: 480px;
}
.ig5-tok-kw { color: #c084fc; font-weight: 600; }
.ig5-tok-type { color: #38bdf8; }
.ig5-tok-num { color: #fbbf24; }
.ig5-tok-str { color: #34d399; }
.ig5-tok-cmt { color: var(--dsw-alias-label-tertiary, #64748b); font-style: italic; }
.ig5-tok-fn { color: #93c5fd; }
.ig5-tok-pre { color: #f472b6; }
@media (prefers-color-scheme: light) {
  :root:not([data-theme="dark"]) .ig5-tok-kw { color: #7e22ce; }
  :root:not([data-theme="dark"]) .ig5-tok-type { color: #0369a1; }
  :root:not([data-theme="dark"]) .ig5-tok-num { color: #b45309; }
  :root:not([data-theme="dark"]) .ig5-tok-str { color: #047857; }
  :root:not([data-theme="dark"]) .ig5-tok-fn { color: #1d4ed8; }
  :root:not([data-theme="dark"]) .ig5-tok-pre { color: #be185d; }
}
.ig5-cfg-canvas {
  width: 100%;
  height: 460px;
  border: 1px solid var(--dsw-alias-border-l2, #334155);
  border-radius: 9px;
  background-color: var(--dsw-alias-bg-layer-2, #0f172a);
  background-image: radial-gradient(color-mix(in srgb, var(--dsw-alias-label-secondary, #94a3b8) 22%, transparent) 1px, transparent 1px);
  background-size: 20px 20px;
  touch-action: none;
  cursor: grab;
}
.ig5-cfg-canvas:active { cursor: grabbing; }
.ig5-cfg-node { cursor: pointer; outline: none; }
.ig5-cfg-node rect { fill: var(--dsw-alias-bg-layer-1, #0f172a); stroke: var(--dsw-alias-brand-primary, #38bdf8); stroke-width: 1.6; transition: stroke-width .15s ease, filter .15s ease; }
.ig5-cfg-node:hover rect, .ig5-cfg-node:focus rect { stroke-width: 2.5; filter: drop-shadow(0 0 8px rgba(56, 189, 248, 0.42)); }
.ig5-cfg-node text { fill: var(--dsw-alias-label-primary, #e2e8f0); font-size: 12px; }
.ig5-cfg-edge { fill: none; stroke-width: 1.8; }
.ig5-cfg-edge-label { fill: var(--dsw-alias-label-secondary, #94a3b8); font-size: 11px; paint-order: stroke; stroke: var(--dsw-alias-bg-layer-2, #0f172a); stroke-width: 4px; }
.ig5-code-line { display: block; min-height: 1.6em; padding: 0 4px; border-left: 2px solid transparent; }
.ig5-code-line:hover { background: color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 7%, transparent); }
.ig5-code-line.focused { background: color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 18%, transparent); border-left-color: var(--dsw-alias-brand-primary, #38bdf8); }
.ig5-code-line mark { background: #facc15; color: #172033; border-radius: 2px; padding: 0 2px; }
.ig5-form-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin: 8px 0; }
.ig5-textarea { box-sizing: border-box; width: 100%; min-height: 120px; padding: 10px; resize: vertical; color: var(--dsw-alias-label-primary, #e2e8f0); background: var(--dsw-alias-bg-layer-2, #101828); border: 1px solid var(--dsw-alias-border-l2, #334155); border-radius: 6px; }
.ig5-error { color: var(--dsw-alias-state-error-primary, #f87171); white-space: pre-wrap; overflow-wrap: anywhere; }
.ig5-action-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  margin-bottom: 12px;
  border-radius: 14px;
  background: var(--dsw-alias-bg-layer-1, rgba(16, 20, 28, 0.66));
  backdrop-filter: blur(18px) saturate(140%);
  -webkit-backdrop-filter: blur(18px) saturate(140%);
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.1));
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05);
}
.ig5-toast-banner {
  padding: 6px 12px;
  border-radius: 6px;
  font-size: 12px;
  margin: 6px 0;
  border: 1px solid var(--dsw-alias-border-l2, rgba(255,255,255,0.14));
  background: var(--dsw-alias-bg-layer-2, rgba(255,255,255,0.05));
}
.ig5-toast-banner.ok {
  border-color: color-mix(in srgb, var(--dsw-alias-state-success-primary, #10b981) 45%, transparent);
  color: var(--dsw-alias-state-success-primary, #10b981);
}
.ig5-toast-banner.err {
  border-color: color-mix(in srgb, var(--dsw-alias-state-error-primary, #ef4444) 45%, transparent);
  color: var(--dsw-alias-state-error-primary, #ef4444);
}
.ig5-reg-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(175px, 1fr));
  gap: 6px;
  margin: 10px 0;
}
.ig5-reg-cell {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  padding: 5px 9px;
  border-radius: 6px;
  background: var(--dsw-alias-bg-layer-2, rgba(255,255,255,0.05));
  border: 1px solid var(--dsw-alias-border-l1, rgba(255,255,255,0.08));
  font-size: 11px;
}

/* 进度条 (.lc-bar-track 对齐) */
.ig5-track {
  background: color-mix(in srgb, var(--dsw-alias-label-secondary, #888) 18%, transparent);
  border-radius: 4px;
  width: 100%;
  height: 6px;
  overflow: hidden;
  position: relative;
}
.ig5-fill {
  border-radius: 4px;
  height: 100%;
  background: var(--dsw-alias-brand-primary, #3b82f6);
  transition: width 0.3s ease;
}

/* 状态小圆点 */
.ig5-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex: none;
  display: inline-block;
}
@keyframes ig5Pulse { 0%,100%{opacity:1} 50%{opacity:.4} }
@keyframes ig5Shimmer { 0%{background-position:200% 0} 100%{background-position:-200% 0} }
.ig5-pulse { animation: ig5Pulse 1.2s ease-in-out infinite; }

/* AI 全自动任务进度与实时轨迹面板 (Antigravity Frost 冰晶毛玻璃) */
.ig5-mission {
  position: relative;
  overflow: hidden;
  background: var(--dsw-alias-bg-layer-1, rgba(16, 20, 28, 0.66));
  backdrop-filter: blur(20px) saturate(145%);
  -webkit-backdrop-filter: blur(20px) saturate(145%);
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.11));
  border-radius: 14px;
  padding: 14px 16px;
  margin-bottom: 12px;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06), 0 10px 32px rgba(0, 0, 0, 0.28);
}
.ig5-mission-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 10px;
}
.ig5-mission-title {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 13px;
  font-weight: 500;
  color: var(--dsw-alias-label-primary, #f4f6fa);
}
.ig5-mission-bar {
  width: 100%;
  height: 2px;
  border-radius: 999px;
  background: rgba(255, 255, 255, 0.07);
  overflow: hidden;
  margin-bottom: 12px;
}
.ig5-mission-bar-fill {
  height: 100%;
  border-radius: 999px;
  background: linear-gradient(90deg, rgba(186, 230, 253, 0.45), rgba(240, 249, 255, 0.95), rgba(186, 230, 253, 0.45));
  background-size: 200% 100%;
  transition: width 0.4s cubic-bezier(0.22, 1, 0.36, 1);
}
.ig5-mission-bar-fill.active {
  animation: ig5Shimmer 2.4s linear infinite;
}
.ig5-stepper {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 8px;
}
@media (max-width: 760px) {
  .ig5-stepper { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.ig5-step {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 9px 11px;
  border-radius: 10px;
  background: var(--dsw-alias-bg-layer-2, rgba(24, 30, 42, 0.48));
  border: 1px solid var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.065));
  min-width: 0;
  transition: border-color .2s ease, background-color .2s ease;
}
.ig5-step.done {
  border-color: rgba(110, 231, 183, 0.24);
  background: rgba(110, 231, 183, 0.045);
}
.ig5-step.active {
  border-color: rgba(226, 242, 255, 0.34);
  background: rgba(226, 242, 255, 0.08);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.1);
}
.ig5-step-num {
  flex: none;
  width: 22px;
  height: 22px;
  border-radius: 6px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 11px;
  font-weight: 600;
  background: rgba(255, 255, 255, 0.05);
  color: var(--dsw-alias-label-secondary, #9aa4b6);
}
.ig5-step.done .ig5-step-num {
  background: rgba(110, 231, 183, 0.14);
  color: var(--dsw-alias-state-success-primary, #6ee7b7);
}
.ig5-step.active .ig5-step-num {
  background: rgba(226, 242, 255, 0.16);
  color: #f0f9ff;
}
.ig5-step-body { min-width: 0; flex: 1; }
.ig5-step-name {
  font-size: 11.5px;
  font-weight: 500;
  color: var(--dsw-alias-label-primary, #f4f6fa);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.ig5-step-sub {
  font-size: 10.5px;
  color: var(--dsw-alias-label-secondary, #9aa4b6);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  margin-top: 2px;
}
.ig5-trace-feed {
  margin-top: 10px;
  padding: 8px 11px;
  border-radius: 10px;
  background: rgba(8, 10, 15, 0.56);
  border: 1px solid var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.065));
  max-height: 122px;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  gap: 5px;
}
.ig5-trace-row {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 11px;
  line-height: 1.45;
  color: var(--dsw-alias-label-secondary, #9aa4b6);
}
.ig5-trace-row strong { color: var(--dsw-alias-label-primary, #f4f6fa); font-weight: 500; }
.ig5-btn-cyber {
  background: rgba(240, 249, 255, 0.92);
  color: #0b1120;
  border: 1px solid rgba(255, 255, 255, 0.8);
  box-shadow: 0 2px 14px rgba(186, 230, 253, 0.18);
  font-weight: 600;
}
.ig5-btn-cyber:hover {
  background: #ffffff;
  box-shadow: 0 4px 18px rgba(186, 230, 253, 0.28);
}

/* 底部输入框徽章 */
.ig5-badge-wrap { display: flex; justify-content: center; width: 100%; }
.ig5-badge {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 2px 10px;
  border-radius: 9999px;
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.12));
  background: var(--dsw-alias-bg-layer-2, rgba(255, 255, 255, 0.05));
  font-size: 11px;
  line-height: 18px;
  user-select: none;
  white-space: nowrap;
  cursor: pointer;
  color: var(--dsw-alias-label-secondary, #94a3b8);
  font-weight: 500;
  transition: all var(--ds-transition-duration, .2s) var(--ds-ease-in-out, ease-in-out);
}
.ig5-badge:hover {
  background: var(--dsw-alias-interactive-bg-hover, rgba(255, 255, 255, 0.08));
  color: var(--dsw-alias-label-primary, #e2e8f0);
  border-color: var(--dsw-alias-label-secondary, #94a3b8);
}
@container (max-width: 760px) {
  .ig5-function-workspace { display: block; }
  .ig5-functions-list, .ig5-functions-detail { width: 100%; min-width: 0; margin-bottom: 12px; }
  .ig5-functions-list.is-collapsed { display: none; }
  .ig5-mobile-only { display: inline-flex; }
  .ig5-nav-tabs { flex-wrap: nowrap; max-width: 100%; overflow-x: auto; }
  .ig5-nav-tabs .ig5-gran-btn { flex-shrink: 0; }
  .ig5-card { padding: 12px; }
  .ig5-card-title-text { min-width: 0; flex-wrap: wrap; overflow-wrap: anywhere; }
  .ig5-form-row, .ig5-card-title > div { flex-wrap: wrap; }
  .ig5-btn, .ig5-gran-btn, .ig5-select { min-height: 44px; }
  .ig5-input, .ig5-select, .ig5-textarea { font-size: 16px; max-width: 100%; min-width: 0; }
  .ig5-functions-list .ig5-table-wrap { max-height: 280px; }
  .ig5-cfg-canvas { height: 360px; }
}
@media (max-width: 760px) {
  .ig5-root { padding: 12px 10px calc(20px + env(safe-area-inset-bottom, 0px)); }
  .ig5-function-workspace { display: block; }
  .ig5-functions-list, .ig5-functions-detail { width: 100%; min-width: 0; margin-bottom: 12px; }
  .ig5-functions-list.is-collapsed { display: none; }
  .ig5-mobile-only { display: inline-flex; }
  .ig5-nav-tabs { flex-wrap: nowrap; max-width: 100%; overflow-x: auto; }
  .ig5-nav-tabs .ig5-gran-btn { flex-shrink: 0; }
  .ig5-btn, .ig5-gran-btn, .ig5-select { min-height: 44px; }
  .ig5-input, .ig5-select, .ig5-textarea { font-size: 16px; max-width: 100%; min-width: 0; }
  .ig5-card { padding: 12px; }
  .ig5-card-title-text, .ig5-form-row, .ig5-card-title > div { flex-wrap: wrap; min-width: 0; }
  .ig5-functions-list .ig5-table-wrap { max-height: 280px; }
  .ig5-cfg-canvas { height: 360px; }
}
@media (prefers-reduced-motion: reduce) {
  .ig5-root *, .ig5-pulse { animation: none; transition: none; }
}

/* ── v1.6.0 Pro Flagship RE IDE 扩展样式 (Binary Ninja / ImHex / Cutter 视觉语言) ── */
.ig5-overview-hero {
  position: relative;
  overflow: hidden;
  background: linear-gradient(180deg, color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 6%, var(--dsw-alias-bg-layer-1, rgba(15, 23, 42, 0.72))), var(--dsw-alias-bg-layer-1, rgba(15, 23, 42, 0.6)));
}
.ig5-overview-hero::before {
  content: "";
  position: absolute;
  top: 0; left: 0; right: 0; height: 2px;
  background: linear-gradient(90deg, #38bdf8 0%, #10b981 50%, #a855f7 100%);
  opacity: 0.88;
}
.ig5-kbd {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 0 5px;
  min-width: 18px;
  height: 18px;
  font-size: 10px;
  border-radius: 4px;
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.18));
  background: var(--dsw-alias-bg-layer-3, rgba(255, 255, 255, 0.06));
  color: var(--dsw-alias-label-secondary, #94a3b8);
  font-family: var(--ds-font-family-code, ui-monospace, monospace);
  margin-left: 4px;
}
.ig5-split-ide {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  gap: 10px;
  align-items: stretch;
}
@container (max-width: 900px) {
  .ig5-split-ide { grid-template-columns: 1fr; }
}
.ig5-split-pane {
  display: flex;
  flex-direction: column;
  min-width: 0;
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.12));
  border-radius: 8px;
  background: var(--dsw-alias-bg-layer-2, rgba(2, 6, 23, 0.42));
  overflow: hidden;
}
.ig5-split-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 10px;
  font-size: 11px;
  font-weight: 600;
  border-bottom: 1px solid var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.08));
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 5%, transparent);
}
.ig5-code-ln {
  display: inline-block;
  width: 38px;
  padding-right: 10px;
  margin-right: 8px;
  text-align: right;
  user-select: none;
  opacity: 0.42;
  border-right: 1px solid var(--dsw-alias-border-l1, rgba(255, 255, 255, 0.08));
}
.ig5-asm-row {
  display: flex;
  gap: 10px;
  padding: 1px 4px;
  border-radius: 3px;
  line-height: 1.55;
  white-space: pre;
}
.ig5-asm-row:hover {
  background: color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 10%, transparent);
}
.ig5-asm-ea { color: #64748b; flex: none; }
.ig5-asm-bytes { color: #94a3b8; opacity: 0.72; width: 148px; overflow: hidden; text-overflow: ellipsis; flex: none; }
.ig5-asm-call { color: #f59e0b; font-weight: 600; }
.ig5-asm-jmp { color: #c084fc; font-weight: 600; }
.ig5-asm-ret { color: #f43f5e; font-weight: 600; }
.ig5-asm-alu { color: #22d3ee; }
.ig5-asm-mov { color: #60a5fa; }
.ig5-asm-link { color: #38bdf8; text-decoration: underline; cursor: pointer; background: none; border: none; padding: 0; font: inherit; }
.ig5-entropy-ribbon {
  display: flex;
  width: 100%;
  height: 22px;
  border-radius: 6px;
  overflow: hidden;
  border: 1px solid var(--dsw-alias-border-l2, rgba(255, 255, 255, 0.14));
  background: rgba(15, 23, 42, 0.55);
  margin-bottom: 10px;
}
.ig5-entropy-seg {
  height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: 10px;
  font-weight: 600;
  color: #f8fafc;
  text-shadow: 0 1px 2px rgba(0,0,0,0.65);
  overflow: hidden;
  white-space: nowrap;
  border-right: 1px solid rgba(15, 23, 42, 0.5);
  transition: filter 0.15s ease;
}
.ig5-entropy-seg:hover { filter: brightness(1.18); }
.ig5-hex-row {
  display: flex;
  gap: 12px;
  padding: 1px 6px;
  line-height: 1.55;
  font-size: 12px;
}
.ig5-hex-row:hover { background: color-mix(in srgb, var(--dsw-alias-brand-primary, #38bdf8) 9%, transparent); }
.ig5-hex-zero { opacity: 0.32; }
.ig5-hex-ascii { color: #34d399; }
.ig5-hex-ctrl { color: #fbbf24; font-weight: 600; }
.ig5-hex-high { color: #c084fc; }
`;

        function useStyleOnce() {
          react.useEffect(function () {
            var tagId = "dsh-infinite-gen-5/styles";
            if (typeof document !== "undefined" && !document.querySelector("style[data-plugin-css=" + JSON.stringify(tagId) + "]")) {
              var tag = document.createElement("style");
              tag.dataset.plugin = PLUGIN_ID;
              tag.dataset.pluginCss = tagId;
              tag.textContent = CSS;
              document.head.appendChild(tag);
            }
          }, []);
        }

        /* ── 数据源轮询与全自动直连动作回路 ── */
        function feedSignature(data) {
          if (!data || typeof data !== "object") return "null";
          // A paused worker and shared budgets can change without a DB revision.
          // Poll timestamps, uptime and read telemetry must not retrigger reads.
          var sessions = (data.sessions || []).map(function (s) {
            return [s.key, s.target, s.engine, s.alive, s.ready, s.partial, s.n_funcs, s.bits,
              s.dbRevision, s.attachmentId, s.artifactId, s.projectId, s.sha256, s.provider,
              s.runtime, s.executionLocation, s.guestExecutionState, s.capabilities];
          });
          return JSON.stringify([sessions, data.jobs, data.activeBudgets, data.config, data.implementation, data.error]);
        }

        function workbenchApproval(config) {
          var mode = config && config.approvalMode;
          if (mode === "auto") return { label: "全自动模式", detail: "工作台可直接提交操作", tone: "success" };
          if (mode === "strict") return { label: "严格审批", detail: "工作台禁止直接执行，请通过宿主提交", tone: "read" };
          return { label: "审批策略未知", detail: "尚未收到有效策略，请核对宿主设置", tone: "warn" };
        }

        function useJobsFeed(refreshNonce) {
          var pair = react.useState(null);
          var feed = pair[0];
          var setFeed = pair[1];
          var sigRef = react.useRef("");
          react.useEffect(function () {
            var alive = true;
            var timer = null;
            function tick() {
              fetch("/ig5-jobs")
                .then(function (r) { return r.json(); })
                .then(function (data) {
                  if (!alive) return;
                  var nextSig = feedSignature(data);
                  if (nextSig !== sigRef.current) {
                    sigRef.current = nextSig;
                    setFeed(data);
                  }
                  var isRunning = (data.jobs || []).some(function (j) { return j.state === "running"; });
                  var hidden = typeof document !== "undefined" && document.hidden === true;
                  timer = setTimeout(tick, isRunning ? 1000 : (hidden ? 8000 : 3500));
                })
                .catch(function () {
                  if (!alive) return;
                  if (sigRef.current !== "null") {
                    sigRef.current = "null";
                    setFeed(null);
                  }
                  timer = setTimeout(tick, 5000);
                });
            }
            sigRef.current = "";
            tick();
            return function () { alive = false; if (timer) clearTimeout(timer); };
          }, [refreshNonce || 0]);
          return feed;
        }

        function runWorkbenchAction(tool, args) {
          return fetch("/ig5-action", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ tool: String(tool || ""), args: args || {} }),
          }).then(function (r) {
            return r.json().catch(function () { return { ok: false, error: "HTTP " + r.status }; });
          }).then(function (j) {
            if (!j || j.ok === false) {
              var msg = j && j.error ? (typeof j.error === "string" ? j.error : (j.error.message || JSON.stringify(j.error))) : "执行失败";
              throw new Error(msg);
            }
            return j.result;
          });
        }

        function useDash(props) {
          try {
            if (props && typeof props.useProjection === "function") {
              return props.useProjection("ig5dash");
            }
          } catch (e) {}
          return null;
        }

        function basename(p) {
          var s = String(p || "");
          var i = Math.max(s.lastIndexOf("/"), s.lastIndexOf("\\"));
          return i >= 0 ? s.slice(i + 1) : s;
        }

        function engineName(engine) { return engine === "ghidra" ? "Ghidra" : engine === "x64dbg" ? "x64dbg" : engine === "xdec" ? "xdec" : "Reverse"; }
        function sessionIdentity(session) { return JSON.stringify([session.key || "", session.target || "", session.engine || "reverse"]); }
        function parseWorkbenchFocus(value) {
          var focus = value;
          if (typeof value === "string") {
            if (value.length > 8192) return null;
            try { focus = JSON.parse(value); } catch (e) { return null; }
          }
          if (!focus || typeof focus !== "object" || Array.isArray(focus)) return null;
          if (focus.kind !== undefined && focus.kind !== IG5_FOCUS_KIND) return null;
          if (focus.v !== 1 || ["reverse", "ghidra", "xdec"].indexOf(focus.engine) === -1 || typeof focus.target !== "string" || !focus.target || typeof focus.ea !== "string" || !/^0x[0-9a-f]{1,16}$/i.test(focus.ea)) return null;
          return { v: 1, engine: focus.engine, target: focus.target, ea: "0x" + BigInt(focus.ea).toString(16), name: typeof focus.name === "string" ? focus.name : "", artifactId: typeof focus.artifactId === "string" ? focus.artifactId : null, projectId: typeof focus.projectId === "string" ? focus.projectId : null };
        }
        function isOpenOnlyFocus(value) {
          return !!(value && typeof value === "object" && value.kind === IG5_FOCUS_KIND && value.open === true);
        }
        // Normalize the actual worker contracts once, before rendering. Keep
        // provenance and native fields intact; rows is a workbench-only alias.
        function normalizeReadData(type, data) {
          if (["xrefs", "calls", "strings", "listing"].indexOf(type) === -1) return data;
          if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("分析数据格式无效");
          function list(primary) {
            var value = data[primary] !== undefined ? data[primary] : data.rows;
            if (!Array.isArray(value) || value.some(function (row) { return !row || typeof row !== "object" || Array.isArray(row); })) throw new Error("分析数据格式无效: " + type + "." + primary);
            return value;
          }
          if (type === "xrefs") return Object.assign({}, data, { rows: list("hits").map(function (row) {
            return Object.assign({}, row, { func_name: row.func_name || row.func || "", from: row.from || row.other || row.ea });
          }) });
          if (type === "calls") return Object.assign({}, data, { rows: list("calls") });
          if (type === "strings") return Object.assign({}, data, { strings: list("strings").map(function (row) {
            return Object.assign({}, row, { str: typeof row.text === "string" ? row.text : (typeof row.str === "string" ? row.str : "") });
          }) });
          if (type === "listing") return Object.assign({}, data, { rows: list("items").map(function (row) {
            var perm = row.perm;
            if (typeof perm === "number") perm = (perm & 4 ? "r" : "-") + (perm & 2 ? "w" : "-") + (perm & 1 ? "x" : "-");
            return Object.assign({}, row, { perm: typeof perm === "string" ? perm : "" });
          }) });
          return data;
        }
        var readIdentityFields = ["target", "engine", "projectId", "artifactId", "sha256", "provider", "attachmentId", "dbRevision"];
        function captureReadSnapshot(session) {
          if (!session) return null;
          var snapshot = {};
          readIdentityFields.forEach(function (field) { snapshot[field] = session[field]; });
          if (readIdentityFields.some(function (field) { return field === "dbRevision" ? !Number.isSafeInteger(snapshot[field]) || snapshot[field] < 0 || Object.is(snapshot[field], -0) : typeof snapshot[field] !== "string" || !snapshot[field]; })) throw new Error("分析会话身份尚未就绪，请刷新后重试");
          return Object.freeze(snapshot);
        }
        function readData(type, target, params, engine, session) {
          var expected;
          var captureRead = ["capture_status", "capture_history", "capture_detail", "knowledge"].indexOf(type) !== -1;
          try { expected = !captureRead && ["analyses", "analysis_result", "approvals", "debug_state"].indexOf(type) === -1 ? captureReadSnapshot(session) : null; }
          catch (error) { return Promise.reject(error); }
          var base = { type: type, target: target || "" };
          if (type === "knowledge") delete base.target;
          if (!captureRead && (engine || ["analyses", "analysis_result"].indexOf(type) === -1)) base.engine = engine || "reverse";
          Object.keys(params || {}).forEach(function (key) { if (params[key] !== undefined && params[key] !== null) base[key] = params[key]; });
          if (expected) base.expected_snapshot = JSON.stringify(expected);
          var query = new URLSearchParams(base);
          return fetch("/ig5-data?" + query.toString()).then(function (r) {
            if (!r.ok) throw new Error("读取失败 (HTTP " + r.status + ")");
            return r.json();
          }).then(function (j) {
            if (!j || j.error) throw new Error((j && j.error) || "空响应");
            if (expected && readIdentityFields.some(function (field) { return j[field] !== expected[field] || !j.data || !j.data._ig5 || j.data._ig5[field] !== expected[field]; })) throw new Error("分析会话已变化，请刷新后重试");
            return normalizeReadData(type, j.data);
          });
        }

        // Every selection owns a generation; old reads must never paint a newer selection.
        function makeRequestGate() {
          var generation = 0;
          return { next: function () { generation += 1; return generation; }, isCurrent: function (value) { return value === generation; } };
        }

        function highlightParts(code, variable) {
          var source = String(code || "");
          if (!variable) return [{ text: source, match: false }];
          var escaped = String(variable).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
          var re = new RegExp("(^|[^A-Za-z0-9_$])(" + escaped + ")(?=$|[^A-Za-z0-9_$])", "g");
          var result = [], position = 0, match;
          while ((match = re.exec(source))) {
            var start = match.index + match[1].length;
            if (start > position) result.push({ text: source.slice(position, start), match: false });
            result.push({ text: match[2], match: true });
            position = start + match[2].length;
          }
          if (position < source.length || !result.length) result.push({ text: source.slice(position), match: false });
          return result;
        }

        var C_KEYWORDS = Object.create(null);
        ["if", "else", "for", "while", "do", "switch", "case", "default", "break", "continue", "return", "goto", "sizeof", "typedef", "struct", "union", "enum", "const", "volatile", "static", "extern", "inline", "register", "true", "false", "NULL"].forEach(function (k) { C_KEYWORDS[k] = true; });
        var C_TYPES = Object.create(null);
        ["void", "int", "char", "short", "long", "float", "double", "unsigned", "signed", "bool", "size_t", "ssize_t", "uintptr_t", "intptr_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t", "BYTE", "WORD", "DWORD", "QWORD", "BOOL", "HANDLE", "PVOID", "LPVOID", "LPCSTR", "LPCWSTR", "HRESULT", "NTSTATUS", "undefined", "undefined1", "undefined2", "undefined4", "undefined8", "ulonglong", "longlong", "uchar", "ushort", "uint", "ulong", "__int8", "__int16", "__int32", "__int64", "__fastcall", "__stdcall", "__cdecl", "__thiscall"].forEach(function (t) { C_TYPES[t] = true; });

        function tokenizeC(code) {
          var src = String(code == null ? "" : code);
          if (!src || src.length > 48000) return [{ kind: "plain", text: src }];
          var re = /(\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|^\s*#[A-Za-z_][A-Za-z0-9_]*|\b0x[0-9a-fA-F]+[uUlL]*\b|\b\d+(?:[uUlL]+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/gm;
          var out = [], pos = 0, m;
          function pushTok(kind, txt) {
            if (!txt) return;
            if (kind === "plain" && out.length && out[out.length - 1].kind === "plain") {
              out[out.length - 1].text += txt;
            } else {
              out.push({ kind: kind, text: txt });
            }
          }
          while ((m = re.exec(src))) {
            if (m.index > pos) pushTok("plain", src.slice(pos, m.index));
            var tok = m[0], kind = "plain";
            if (tok.slice(0, 2) === "//" || tok.slice(0, 2) === "/*") kind = "cmt";
            else if (tok.charAt(0) === '"' || tok.charAt(0) === "'") kind = "str";
            else if (tok.trim().charAt(0) === "#") kind = "pre";
            else if (/^(?:0x|\d)/i.test(tok)) kind = "num";
            else if (C_KEYWORDS[tok]) kind = "kw";
            else if (C_TYPES[tok]) kind = "type";
            else if (/^\s*\(/.test(src.slice(re.lastIndex, re.lastIndex + 16))) kind = "fn";
            pushTok(kind, tok);
            pos = re.lastIndex;
          }
          if (pos < src.length || !out.length) pushTok("plain", src.slice(pos));
          return out;
        }

        function renderHighlightedCode(code) {
          var tokens = tokenizeC(code);
          if (tokens.length === 1 && tokens[0].kind === "plain") return tokens[0].text;
          return tokens.map(function (t, i) {
            return t.kind === "plain" ? t.text : el("span", { key: "t" + i, className: "ig5-tok-" + t.kind }, t.text);
          });
        }

        function renderCodeLines(lines, variable) {
          return (lines || []).map(function (line, index) {
            var code = typeof line === "string" ? line : (line.code || line.text || "");
            var parts = highlightParts(code, variable);
            return el("span", { key: index, className: "ig5-code-line" + (parts.some(function (p) { return p.match; }) ? " focused" : "") },
              el("span", { style: { opacity: 0.5, display: "inline-block", width: 46, userSelect: "none" } }, String(line.line_no || index + 1)),
              parts.map(function (p, i) { return p.match ? el("mark", { key: i }, p.text) : el("span", { key: i }, renderHighlightedCode(p.text)); }));
          });
        }

        /* ── v1.6.0 Pro 反汇编语法着色、ImHex 双栏十六进制检视与香农熵光谱带 ── */
        function classifyAsmMnemonic(mnem) {
          var m = String(mnem || "").toLowerCase();
          if (/^(call|bl|blr|syscall|svc|int)$/.test(m)) return "ig5-asm-call";
          if (/^(jmp|je|jne|jz|jnz|ja|jae|jb|jbe|jg|jge|jl|jle|js|jns|jo|jno|b|b\.\w+|cbz|cbnz|tbz|tbnz|loop\w*)$/.test(m)) return "ig5-asm-jmp";
          if (/^(ret|retn|retf|iret\w*)$/.test(m)) return "ig5-asm-ret";
          if (/^(xor|pxor|eor|add|sub|imul|mul|idiv|div|and|or|shl|shr|sar|rol|ror|cmp|test|tst)$/.test(m)) return "ig5-asm-alu";
          if (/^(mov\w*|lea|push\w*|pop\w*|ldr\w*|str\w*|stp|ldp)$/.test(m)) return "ig5-asm-mov";
          return "";
        }

        function renderColoredAsmRows(rows, onJump) {
          if (!Array.isArray(rows) || !rows.length) {
            return el("div", { className: "ig5-card-sub", style: { padding: 16 } }, "暂无反汇编指令数据。");
          }
          return el("div", { className: "ig5-code-box ig5-mono", style: { margin: 0, borderRadius: 0, border: "none", maxHeight: 520 } },
            rows.map(function (row, idx) {
              var text = String(row.text || row.disasm || "");
              var sp = text.indexOf(" ");
              var mnem = sp > 0 ? text.slice(0, sp) : text;
              var ops = sp > 0 ? text.slice(sp) : "";
              var cls = classifyAsmMnemonic(mnem);
              var opNodes = [];
              var addrRe = /0x[0-9a-fA-F]{4,16}/g;
              var last = 0, match;
              while ((match = addrRe.exec(ops)) !== null) {
                if (match.index > last) opNodes.push(ops.slice(last, match.index));
                (function (targetAddr) {
                  opNodes.push(typeof onJump === "function"
                    ? el("button", { key: "a" + match.index, type: "button", className: "ig5-asm-link", onClick: function () { onJump(targetAddr); } }, targetAddr)
                    : el("span", { key: "a" + match.index, style: { color: "#38bdf8" } }, targetAddr));
                })(match[0]);
                last = addrRe.lastIndex;
              }
              if (last < ops.length) opNodes.push(ops.slice(last));
              return el("div", { key: idx, className: "ig5-asm-row" },
                el("span", { className: "ig5-asm-ea" }, String(row.ea || "")),
                el("span", { className: "ig5-asm-bytes" }, String(row.bytes || "")),
                el("span", null, el("span", { className: cls }, mnem), opNodes)
              );
            })
          );
        }

        function computeHexByteStats(bytes) {
          if (!bytes.length) return { entropy: 0, zeros: 0, ascii: 0, high: 0 };
          var counts = Object.create(null), zeros = 0, ascii = 0, high = 0;
          for (var i = 0; i < bytes.length; i++) {
            var b = bytes[i];
            counts[b] = (counts[b] || 0) + 1;
            if (b === 0) zeros++;
            else if (b >= 0x20 && b <= 0x7e) ascii++;
            else if (b >= 0x80) high++;
          }
          var ent = 0, n = bytes.length;
          Object.keys(counts).forEach(function (k) {
            var p = counts[k] / n;
            ent -= p * (Math.log(p) / Math.LN2);
          });
          return { entropy: ent, zeros: zeros, ascii: ascii, high: high };
        }

        function renderImHexInspector(hexStr, baseEaStr) {
          var clean = String(hexStr || "").replace(/[^0-9a-fA-F]/g, "");
          var bytes = [];
          for (var i = 0; i + 1 < clean.length; i += 2) {
            bytes.push(parseInt(clean.slice(i, i + 2), 16));
          }
          if (!bytes.length) {
            return el("div", { className: "ig5-card-sub", style: { padding: 16 } }, "暂无十六进制字节数据。");
          }
          var baseBig = 0n;
          try { if (baseEaStr && /^0x[0-9a-fA-F]+$/.test(baseEaStr)) baseBig = BigInt(baseEaStr); } catch (e) {}
          var stats = computeHexByteStats(bytes);
          var rows = [];
          for (var r = 0; r < bytes.length; r += 16) {
            var slice = bytes.slice(r, r + 16);
            var rowAddr = "0x" + (baseBig + BigInt(r)).toString(16).padStart(8, "0");
            var hexSpans = [], asciiChars = [];
            for (var c = 0; c < 16; c++) {
              if (c < slice.length) {
                var v = slice[c];
                var bCls = v === 0 ? "ig5-hex-zero"
                  : (v === 0x90 || v === 0xcc || v === 0xc3 || v === 0xe8 || v === 0xe9) ? "ig5-hex-ctrl"
                  : (v >= 0x20 && v <= 0x7e) ? "ig5-hex-ascii"
                  : v >= 0x80 ? "ig5-hex-high" : "";
                hexSpans.push(el("span", { key: "h" + c, className: bCls }, v.toString(16).padStart(2, "0").toUpperCase() + (c === 7 ? "  " : " ")));
                asciiChars.push(el("span", { key: "c" + c, className: bCls }, v >= 0x20 && v <= 0x7e ? String.fromCharCode(v) : "."));
              } else {
                hexSpans.push(el("span", { key: "h" + c }, c === 7 ? "    " : "   "));
                asciiChars.push(el("span", { key: "c" + c }, " "));
              }
            }
            rows.push(el("div", { key: r, className: "ig5-hex-row ig5-mono" },
              el("span", { className: "ig5-asm-ea", style: { minWidth: 112 } }, rowAddr),
              el("span", { style: { flex: "none", whiteSpace: "pre" } }, hexSpans),
              el("span", { style: { borderLeft: "1px solid rgba(148,163,184,0.2)", paddingLeft: 10, whiteSpace: "pre" } }, asciiChars)
            ));
          }
          return el("div", null,
            el("div", { style: { display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center", marginBottom: 8 } },
              el("span", { className: "ig5-chip read ig5-mono" }, "采样 " + bytes.length + " B · 局部熵 " + stats.entropy.toFixed(3) + " / 8.0"),
              el("span", { className: "ig5-chip ig5-mono" }, "可打印 ASCII: " + Math.round((stats.ascii / bytes.length) * 100) + "%"),
              el("span", { className: "ig5-chip ig5-mono" }, "零字节: " + Math.round((stats.zeros / bytes.length) * 100) + "%"),
              el("span", { className: "ig5-card-sub" }, "色例：绿=ASCII · 黄=RET/CALL/JMP/INT3 · 紫=高字节 · 暗=0x00")
            ),
            el("div", { className: "ig5-code-box ig5-mono", style: { maxHeight: 480, padding: "8px 6px" } }, rows)
          );
        }

        function renderEntropyRibbon(entropies) {
          if (!Array.isArray(entropies) || !entropies.length) return null;
          var totalWeight = entropies.reduce(function (acc, item) {
            var sz = Number(item.size || item.virtualSize || item.rawSize || 1);
            return acc + Math.max(1, Math.log2(sz + 2));
          }, 0);
          return el("div", null,
            el("div", { className: "ig5-entropy-ribbon", "aria-label": "地址空间熵分布光谱带" },
              entropies.map(function (e, i) {
                var ent = Number(e.entropy || 0);
                var sz = Number(e.size || e.virtualSize || e.rawSize || 1);
                var w = Math.max(4, Math.round((Math.max(1, Math.log2(sz + 2)) / Math.max(1, totalWeight)) * 100));
                var bg = ent >= 7.2
                  ? "linear-gradient(90deg, #dc2626, #f59e0b)"
                  : ent >= 6.2
                  ? "linear-gradient(90deg, #2563eb, #0ea5e9)"
                  : "linear-gradient(90deg, #059669, #0d9488)";
                return el("div", {
                  key: i,
                  className: "ig5-entropy-seg ig5-mono",
                  style: { width: w + "%", background: bg },
                  title: e.name + " · 熵 " + ent.toFixed(3) + (ent >= 7.2 ? " (高熵疑似加壳/加密)" : ent >= 6.2 ? " (原生机器码区间)" : " (常量/数据段)")
                }, w >= 9 ? e.name : "");
              })
            ),
            el("div", { className: "ig5-card-sub", style: { display: "flex", gap: 14, fontSize: 11, marginBottom: 8 } },
              el("span", null, "🟩 <6.2 结构化常量/数据段"),
              el("span", null, "🟦 6.2–7.1 编译机器码 (.text)"),
              el("span", null, "🟥 ≥7.2 高熵压缩壳/加密载荷 (.packed / UPX / VMP)")
            )
          );
        }

        function layoutCfg(cfg) {
          var raw = Array.isArray(cfg && cfg.blocks) ? cfg.blocks : [];
          var nodes = raw.slice(0, 300).map(function (b) { return Object.assign({}, b, { id: String(b.id), succs: (b.succs || []).map(String) }); });
          var byId = Object.create(null), ranks = Object.create(null), levels = Object.create(null), seen = Object.create(null), edges = [];
          nodes.forEach(function (n) { byId[n.id] = n; });
          var sourceEdges = Array.isArray(cfg && cfg.edges) ? cfg.edges : nodes.reduce(function (out, n) { return out.concat(n.succs.map(function (to) { return { from: n.id, to: to }; })); }, []);
          sourceEdges.forEach(function (e) {
            var from = String(e.from), to = String(e.to), key = from + ":" + to;
            if (!byId[from] || !byId[to] || seen[key]) return;
            seen[key] = true; edges.push({ from: from, to: to, label: String(e.label || "") });
            if (byId[from].succs.indexOf(to) < 0) byId[from].succs.push(to);
          });
          var maxRank = -1;
          nodes.forEach(function (root) {
            if (ranks[root.id] !== undefined) return;
            ranks[root.id] = maxRank + 1;
            var queue = [root.id];
            while (queue.length) {
              var id = queue.shift(), rank = ranks[id]; maxRank = Math.max(maxRank, rank);
              byId[id].succs.forEach(function (to) { if (byId[to] && ranks[to] === undefined) { ranks[to] = rank + 1; queue.push(to); } });
            }
          });
          var width = 300;
          nodes.forEach(function (n) {
            var rank = ranks[n.id], column = levels[rank] || 0; levels[rank] = column + 1;
            n.x = 44 + column * 290; n.y = 36 + rank * 132; n.width = 244; n.height = 88;
            width = Math.max(width, n.x + 290);
          });
          edges.forEach(function (e) {
            var a = byId[e.from], b = byId[e.to], back = b.y <= a.y;
            var x1 = a.x + a.width / 2, y1 = a.y + a.height, x2 = b.x + b.width / 2, y2 = b.y;
            if (back) {
              x1 = a.x + a.width; y1 = a.y + a.height / 2; x2 = b.x + b.width; y2 = b.y + b.height / 2;
              var side = Math.max(x1, x2) + 28;
              e.path = "M " + x1 + " " + y1 + " C " + side + " " + y1 + ", " + side + " " + y2 + ", " + x2 + " " + y2;
              e.labelX = side; e.labelY = (y1 + y2) / 2;
            } else {
              var mid = (y1 + y2) / 2;
              e.path = "M " + x1 + " " + y1 + " C " + x1 + " " + mid + ", " + x2 + " " + mid + ", " + x2 + " " + y2;
              e.labelX = (x1 + x2) / 2 + 7; e.labelY = mid;
            }
            var branch = a.succs.indexOf(e.to);
            e.label = e.label || (back ? "回边" : (a.succs.length > 1 ? "分支 " + (branch + 1) : "继续"));
            e.color = back ? "#c084fc" : (a.succs.length > 1 && branch > 0 ? "#fbbf24" : "#60a5fa");
          });
          return { nodes: nodes, edges: edges, width: width, height: Math.max(180, (maxRank + 1) * 132 + 40), truncated: raw.length > nodes.length };
        }

        function CfgGraph(props) {
          var model = react.useMemo(function () { return layoutCfg(props.cfg); }, [props.cfg]);
          var cameraPair = react.useState({ scale: 1, x: 0, y: 0 });
          var camera = cameraPair[0], setCamera = cameraPair[1], drag = react.useRef(null);
          var canvas = react.useRef(null), viewportPair = react.useState({ width: 800, height: 520 });
          var viewport = viewportPair[0], setViewport = viewportPair[1];
          var pointers = react.useRef({}), pinch = react.useRef(null);
          var touches = react.useRef({});
          var marker = react.useRef("ig5-arrow-" + Math.random().toString(36).slice(2));
          function fitCamera() { return cfgFitCamera(model, viewport.width, viewport.height); }
          react.useEffect(function () {
            if (!canvas.current) return;
            var svg = canvas.current;
            function wheel(e) {
              e.preventDefault();
              var point = cfgPointerPoint(e, svg.viewBox.baseVal.width);
              setCamera(function (c) {
                var scale = Math.max(0.01, Math.min(4, c.scale * Math.exp(-e.deltaY * 0.001)));
                return { scale: scale, x: point.x - (point.x - c.x) * scale / c.scale, y: point.y - (point.y - c.y) * scale / c.scale };
              });
            }
            svg.addEventListener("wheel", wheel, { passive: false });
            var observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(function (entries) {
              var box = entries[0].contentRect;
              if (box.width > 0 && box.height > 0) setViewport({ width: box.width, height: box.height });
            });
            if (observer) observer.observe(svg);
            return function () { if (observer) observer.disconnect(); svg.removeEventListener("wheel", wheel); };
          }, []);
          react.useEffect(function () { setCamera(fitCamera()); }, [props.cfg, viewport.width, viewport.height]);
          function zoom(factor) { setCamera(function (c) {
            var scale = Math.max(0.01, Math.min(4, c.scale * factor)), x = viewport.width / 2, y = viewport.height / 2;
            return { scale: scale, x: x - (x - c.x) * scale / c.scale, y: y - (y - c.y) * scale / c.scale };
          }); }
          return el("div", null,
            el("div", { className: "ig5-form-row", style: { justifyContent: "space-between" } },
              el("div", { style: { display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" } },
                el("button", { className: "ig5-btn", onClick: function () { zoom(1.2); }, "aria-label": "放大控制流图" }, "+"),
                el("button", { className: "ig5-btn", onClick: function () { zoom(1 / 1.2); }, "aria-label": "缩小控制流图" }, "−"),
                el("button", { className: "ig5-btn", onClick: function () { setCamera(fitCamera()); } }, "适应画布"),
                el("span", { className: "ig5-card-sub" }, "拖动平移 · 双指缩放 · 触控点按 / 鼠标双击基本块 · " + Math.round(camera.scale * 100) + "%")),
              el("div", { style: { display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" } },
                el("span", { className: "ig5-chip", style: { borderColor: "rgba(96,165,250,0.45)", color: "#60a5fa" } }, "● 顺序/主分支"),
                el("span", { className: "ig5-chip", style: { borderColor: "rgba(251,191,36,0.45)", color: "#fbbf24" } }, "● 条件跳转"),
                el("span", { className: "ig5-chip", style: { borderColor: "rgba(192,132,252,0.45)", color: "#c084fc" } }, "● 循环回边"))),
            el("svg", { ref: canvas, className: "ig5-cfg-canvas", viewBox: "0 0 " + viewport.width + " " + viewport.height, role: "img", "aria-label": "控制流图",
              onPointerDown: function (e) {
                var node = e.target.closest && e.target.closest(".ig5-cfg-node");
                if (e.pointerType !== "touch" && (e.button !== 0 || node)) return;
                var point = cfgPointerPoint(e, viewport.width);
                pointers.current[e.pointerId] = point;
                if (e.pointerType === "touch") touches.current[e.pointerId] = { start: point, moved: false, multi: false, block: node && model.nodes.find(function (n) { return n.id === node.getAttribute("data-node-id"); }) };
                var points = Object.values(pointers.current);
                if (points.length >= 2) Object.values(touches.current).forEach(function (t) { t.multi = true; });
                if (points.length === 2) { pinch.current = cfgPinchStart(points, camera); drag.current = null; }
                else if (points.length > 2) { pinch.current = null; drag.current = null; }
                else drag.current = { point: point, camera: camera };
                e.currentTarget.setPointerCapture(e.pointerId);
              },
              onPointerMove: function (e) {
                if (!pointers.current[e.pointerId]) return;
                var point = cfgPointerPoint(e, viewport.width); pointers.current[e.pointerId] = point;
                var touch = touches.current[e.pointerId];
                if (touch && Math.hypot(point.x - touch.start.x, point.y - touch.start.y) > 8) touch.moved = true;
                var points = Object.values(pointers.current);
                if (pinch.current && points.length === 2) setCamera(cfgPinchCamera(pinch.current, points));
                else if (drag.current) setCamera(Object.assign({}, drag.current.camera, { x: drag.current.camera.x + point.x - drag.current.point.x, y: drag.current.camera.y + point.y - drag.current.point.y }));
              },
              onPointerUp: function (e) {
                var touch = touches.current[e.pointerId];
                if (touch) { var point = cfgPointerPoint(e, viewport.width); if (Math.hypot(point.x - touch.start.x, point.y - touch.start.y) > 8) touch.moved = true; }
                if (touch && !touch.moved && !touch.multi && touch.block) props.onOpen(touch.block);
                delete touches.current[e.pointerId]; delete pointers.current[e.pointerId]; pinch.current = null;
                var points = Object.values(pointers.current); drag.current = points.length === 1 ? { point: points[0], camera: camera } : null;
              },
              onPointerCancel: function () { pointers.current = {}; touches.current = {}; pinch.current = null; drag.current = null; }
            },
              el("defs", null, el("marker", { id: marker.current, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 6, markerHeight: 6, orient: "auto-start-reverse" }, el("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: "#94a3b8" }))),
              el("g", { transform: "translate(" + camera.x + " " + camera.y + ") scale(" + camera.scale + ")" },
                model.edges.map(function (e, i) { return el("g", { key: i }, el("path", { className: "ig5-cfg-edge", d: e.path, stroke: e.color, markerEnd: "url(#" + marker.current + ")" }), el("text", { className: "ig5-cfg-edge-label", x: e.labelX, y: e.labelY }, e.label)); }),
                model.nodes.map(function (n) { return el("g", { key: n.id, className: "ig5-cfg-node", "data-node-id": n.id, transform: "translate(" + n.x + " " + n.y + ")", role: "button", tabIndex: 0, "aria-label": "基本块 " + n.id + " " + n.start,
                  onDoubleClick: function () { props.onOpen(n); }, onKeyDown: function (e) { if (e.key === "Enter") props.onOpen(n); } },
                  el("title", null, n.start + " → " + n.end + "\n" + (n.first || "") + "\n" + (n.last || "")),
                  el("rect", { width: n.width, height: n.height, rx: 7 }),
                  el("text", { x: 12, y: 22, className: "ig5-mono" }, "B" + n.id + " · " + n.start),
                  el("text", { x: 12, y: 43, className: "ig5-mono" }, String(n.first || "").slice(0, 31)),
                  el("text", { x: 12, y: 64, className: "ig5-mono" }, String(n.last || "").slice(0, 31)),
                  el("text", { x: 12, y: 81 }, n.insns + " 条指令")); })
              )),
            model.truncated ? el("div", { className: "ig5-card-sub" }, "图中显示前 300 个基本块；完整拓扑可复制 Mermaid 查看。") : null);
        }

        function cfgFitCamera(model, width, height) {
          var scale = Math.max(0.01, Math.min(1, Math.max(1, width - 24) / model.width, Math.max(1, height - 24) / model.height));
          return { scale: scale, x: (width - model.width * scale) / 2, y: (height - model.height * scale) / 2 };
        }
        function cfgPointerPoint(e, width) {
          var svg = e.currentTarget;
          if (svg.createSVGPoint && svg.getScreenCTM) {
            var matrix = svg.getScreenCTM();
            if (matrix) { var p = svg.createSVGPoint(); p.x = e.clientX; p.y = e.clientY; return p.matrixTransform(matrix.inverse()); }
          }
          var box = svg.getBoundingClientRect(), factor = width / Math.max(1, box.width);
          return { x: (e.clientX - (box.left || 0)) * factor, y: (e.clientY - (box.top || 0)) * factor };
        }
        function cfgPinchStart(points, camera) {
          return { distance: Math.max(1, Math.hypot(points[1].x - points[0].x, points[1].y - points[0].y)),
            center: { x: (points[0].x + points[1].x) / 2, y: (points[0].y + points[1].y) / 2 }, camera: camera };
        }
        function cfgPinchCamera(start, points) {
          var distance = Math.hypot(points[1].x - points[0].x, points[1].y - points[0].y),
            center = { x: (points[0].x + points[1].x) / 2, y: (points[0].y + points[1].y) / 2 },
            scale = Math.max(0.01, Math.min(4, start.camera.scale * distance / start.distance));
          return { scale: scale, x: center.x - (start.center.x - start.camera.x) * scale / start.camera.scale,
            y: center.y - (start.center.y - start.camera.y) * scale / start.camera.scale };
        }

        function normalizedTarget(target) {
          var value = String(target || "");
          return /^[A-Za-z]:[\\/]/.test(value) || /^\\\\/.test(value) ? value.replace(/\//g, "\\").toLowerCase() : value;
        }
        function normalizeAudit(item) {
          var args = item.args || item.arguments || {}, result = item.detail || (item.result && (item.result.value || item.result)) || {};
          return { tool: String(item.tool || item.name || "未知工具"), target: (result.destination && result.destination.target) || (result._ig5 && result._ig5.target) || args.target || item.target || "", engine: (result.destination && result.destination.engine) || (result._ig5 && result._ig5.engine) || args.engine || item.engine || "reverse", time: item.ts || item.time || "", ea: result.ea || args.ea || "", fileOffset: result.fileOffset, before: result.before, after: result.after, isError: item.isError === true || !!(item.result && item.result.isError), detail: typeof result === "string" ? result : String(result.error || result.note || "") };
        }
        function normalizeScan(data) {
          data = data || {};
          function rows(primary, legacy) { return Array.isArray(data[primary]) ? data[primary] : Array.isArray(data[legacy]) ? data[legacy] : []; }
          return {
            entropies: rows("entropies", "entropy").map(function (item) { return Object.assign({}, item, { name: String(item.name || item.segment || "未命名节段") }); }),
            crypto_markers: rows("crypto_markers", "crypto").map(function (item) { return typeof item === "string" ? { name: item } : Object.assign({}, item, { name: String(item.name || item.marker || "未命名常量") }); }),
            suspicious_apis: rows("suspicious_apis", "suspiciousApis").map(function (item) { return typeof item === "string" ? { api: item, module: "" } : Object.assign({}, item, { api: String(item.api || item.name || "未命名 API"), module: String(item.module || "") }); }),
            capabilities: Array.isArray(data.capabilities) ? data.capabilities : (data.capabilities && Array.isArray(data.capabilities.matches) ? data.capabilities.matches : []),
            flossStrings: data.flossStrings && typeof data.flossStrings === "object" ? data.flossStrings : null,
            compilerFingerprints: Array.isArray(data.compilerFingerprints) ? data.compilerFingerprints : (data.compilerFingerprints && Array.isArray(data.compilerFingerprints.detections) ? data.compilerFingerprints.detections : []),
            truncated: data.truncated === true, coverage: data.coverage || {}, limits: data.limits || {}, sourceEngine: data.sourceEngine,
          };
        }
        function buildAnalysisDraft(kind, action, input, parameters, target, engine) {
          if (!["crypto", "protocol"].includes(kind)) throw new Error("请选择解密或协议分析");
          var allowed = kind === "crypto" ? ["inspect", "transform", "recover", "verify"] : ["inspect", "capture", "decode", "infer", "state_infer", "state_validate"];
          if (allowed.indexOf(action) < 0) throw new Error("分析操作无效");
          var extra = parameters ? JSON.parse(parameters) : {};
          if (!extra || typeof extra !== "object" || Array.isArray(extra)) throw new Error("附加参数必须是 JSON 对象");
          var blocked = ["input", "action", "target", "engine", "__proto__", "constructor", "prototype"];
          if (Object.keys(extra).some(function (key) { return blocked.indexOf(key) >= 0; })) throw new Error("附加参数不能覆盖来源或操作");
          var args = Object.assign({ action: action, input: input }, extra);
          if (target) args.target = target;
          if (target && engine) args.engine = engine;
          return "如当前为 Core 工具面，先调用 ig5_profile toolset=full。请调用 ig5_" + kind + "，参数如下；先检查来源与算法／字段假设，再发送：\n" + JSON.stringify(args, null, 2);
        }
        function analysisTemplate(kind, action) {
          if (kind === "crypto" && action === "recover") return { recovery: { method: "auto", max_trials: 4096, max_candidates: 4, max_work_bytes: 16777216 } };
          if (kind === "protocol" && action === "infer") return { inference: { format: "stream", boundary: "unknown", min_frames: 3, max_candidates: 4 } };
          if (kind === "protocol" && action === "state_infer") return { state_model: { merge: "future-equivalent", merge_depth: 2, max_traces: 64, max_events: 4096, max_states: 2048, max_work: 1000000 } };
          if (kind === "protocol" && action === "state_validate") return { state_model: { result_id: "已保存的状态推断报告UUID", model: "prefix-tree" } };
          if (kind === "crypto" && action === "transform") return { recipe: { kind: "xor", key_ref: { ref: "sha256:完整候选密钥引用", result_id: "恢复报告UUID" } } };
          if (kind === "protocol" && action === "decode") return { schema: { fields: [] }, framing: { type: "delimiter", delimiterHex: "0a", includeDelimiter: true } };
          return {};
        }
        function buildStructDraft(target, declaration, engine) {
          return "请按当前宿主审批策略调用 ig5_struct，参数如下：\n" + JSON.stringify(Object.assign({ target: target, action: "define", decl: String(declaration).trim() }, engine ? { engine: engine } : {}), null, 2);
        }

        function StructEditor(props) {
          var declPair = react.useState(props.declaration || "struct Packet {\n  int id;\n  char payload[32];\n};"), decl = declPair[0], setDecl = declPair[1];
          var draftPair = react.useState(""), draft = draftPair[0], setDraft = draftPair[1];
          var noticePair = react.useState(""), notice = noticePair[0], setNotice = noticePair[1];
          var busyPair = react.useState(false), busy = busyPair[0], setBusy = busyPair[1];
          react.useEffect(function () { setDecl(props.declaration || "struct Packet {\n  int id;\n  char payload[32];\n};"); setDraft(""); setNotice(""); }, [props.declaration, props.revision, props.target, props.engine]);
          function insertDraft() {
            try {
              var actions = props.inputActions;
              if (!actions || typeof actions.captureInsertion !== "function" || typeof actions.insertText !== "function") { setNotice("当前视图未提供会话编辑器接口，请复制下方草稿到会话后发送。"); return; }
              var span = actions.captureInsertion();
              if (!actions.insertText("\n" + draft + "\n", span)) { setNotice("会话草稿正在变化或编辑器暂不可用，请重试或复制草稿。"); return; }
              if (typeof actions.persistDraft === "function") actions.persistDraft();
              setNotice("已插入会话草稿，尚未发送或执行。发送后按宿主策略处理。");
            } catch (e) { setNotice("插入草稿失败，请复制下方草稿：" + String(e.message || e)); }
          }
          function applyDirectly() {
            if (!props.target || !decl.trim() || busy) return;
            setBusy(true); setNotice("正在提交结构体声明…");
            runWorkbenchAction("ig5_struct", Object.assign({ target: props.target, action: "define", decl: String(decl).trim() }, props.engine ? { engine: props.engine } : {}))
              .then(function () {
                setBusy(false);
                setNotice("✓ 已编译并写入类型库，可刷新类型列表查看字段布局。");
                if (typeof props.onApplied === "function") props.onApplied();
              })
              .catch(function (err) {
                setBusy(false);
                setNotice("执行失败: " + String(err.message || err));
              });
          }
          return el("div", { style: { marginBottom: 12, borderBottom: "1px solid var(--dsw-alias-border-l2)", paddingBottom: 12 } },
            el("div", { className: "ig5-card-title-text" }, props.name ? "编辑类型声明 · " + props.name : "新增结构体声明"),
            el("p", { className: "ig5-card-sub" }, "可提交编译请求或生成会话草稿。执行权限由宿主决定。修改现有类型时请保留类型名。"),
            el("textarea", { className: "ig5-textarea ig5-mono", "aria-label": "C 结构体声明", value: decl, onChange: function (e) { setDecl(e.target.value); setDraft(""); setNotice(""); } }),
            el("div", { className: "ig5-form-row" },
              el("button", { className: "ig5-btn ig5-btn-primary", disabled: !props.target || !decl.trim() || busy, onClick: applyDirectly }, busy ? "编译写入中…" : "⚡ 提交编译入库"),
              el("button", { className: "ig5-btn", disabled: !props.target || !decl.trim(), onClick: function () { setDraft(buildStructDraft(props.target, decl, props.engine || "reverse")); setNotice("草稿已生成，尚未发送或执行。"); } }, "生成调用草稿")),
            draft ? el("div", null,
              el("textarea", { className: "ig5-textarea ig5-mono", "aria-label": "待发送工具调用草稿", value: draft, onChange: function (e) { setDraft(e.target.value); } }),
              el("div", { className: "ig5-form-row" }, el("button", { className: "ig5-btn", onClick: insertDraft }, "插入会话草稿（待发送）"), el("button", { className: "ig5-btn", onClick: function () { if (navigator.clipboard) navigator.clipboard.writeText(draft).then(function () { setNotice("已复制草稿，尚未发送或执行。"); }).catch(function () { setNotice("复制失败，请手动选择草稿复制。"); }); else setNotice("请手动选择草稿复制。"); } }, "复制草稿"))) : null,
            notice ? el("div", { role: "status", className: "ig5-card-sub" }, notice) : null);
        }

        function activateTopTab(label) {
          try {
            var tabs = document.querySelectorAll('button[role="tab"]');
            for (var i = 0; i < tabs.length; i++) {
              if ((tabs[i].textContent || "").indexOf(label) !== -1 || (tabs[i].textContent || "").indexOf("工作台") !== -1) {
                if (tabs[i].getAttribute("aria-selected") !== "true") tabs[i].click();
                diag("top-tab-activated", label);
                return true;
              }
            }
          } catch (e) {}
          return false;
        }

        /* ── 全自动快捷控制栏 (Quick Action Bar) ── */
        function Ig5QuickActionBar(props) {
          var approval = workbenchApproval(props.config);
          var pathPair = react.useState(""), samplePath = pathPair[0], setSamplePath = pathPair[1];
          var engPair = react.useState(props.defaultEngine || "reverse"), openEng = engPair[0], setOpenEng = engPair[1];
          var jumpPair = react.useState(""), jumpEa = jumpPair[0], setJumpEa = jumpPair[1];
          var statusPair = react.useState(null), status = statusPair[0], setStatus = statusPair[1];
          var busyPair = react.useState(false), busy = busyPair[0], setBusy = busyPair[1];
          var jumpRef = react.useRef(null);
          var cur = props.currentSession;
          var activeBudgets = props.activeBudgets || { count: 0, items: [] };

          react.useEffect(function () {
            if (typeof window === "undefined" || typeof window.addEventListener !== "function") return;
            function onKey(e) {
              var t = e.target;
              if (!t || /^(INPUT|TEXTAREA|SELECT)$/i.test(t.tagName) || t.isContentEditable) return;
              if (e.key === "g" && !e.ctrlKey && !e.metaKey && !e.altKey && jumpRef.current) {
                e.preventDefault();
                jumpRef.current.focus();
              }
            }
            window.addEventListener("keydown", onKey);
            return function () { if (typeof window.removeEventListener === "function") window.removeEventListener("keydown", onKey); };
          }, []);

          function triggerUnlockQuota() {
            if (busy) return;
            setBusy(true);
            setStatus({ kind: "busy", text: "🔓 正在解除会话工具调用共享上限，恢复无限额度…" });
            runWorkbenchAction("ig5_profile", { collaboration: { action: "clear" } })
              .then(function (res) {
                setBusy(false);
                var n = (res && res.collaboration && res.collaboration.clearedSessions) || activeBudgets.count || 0;
                setStatus({ kind: "ok", text: "✓ 已解除全部会话调用上限（清理 " + n + " 个受限账本），当前为无限调用额度！" });
                if (typeof props.onRefresh === "function") props.onRefresh();
              })
              .catch(function (err) {
                setBusy(false);
                setStatus({ kind: "err", text: "解除额度失败: " + String(err.message || err) });
              });
          }

          function triggerOpen() {
            var p = String(samplePath || "").trim();
            if (!p || busy) return;
            setBusy(true);
            setStatus({ kind: "busy", text: "⚡ 正在请求载入并分析样本 (" + engineName(openEng) + ")…" });
            runWorkbenchAction("ig5_open", { path: p, engine: openEng })
              .then(function (res) {
                setBusy(false);
                setSamplePath("");
                setStatus({ kind: "ok", text: "✓ 样本已载入 (" + basename(p) + ") · 函数数: " + ((res && res.n_funcs) || "分析中") });
                if (typeof props.onRefresh === "function") props.onRefresh();
              })
              .catch(function (err) {
                setBusy(false);
                setStatus({ kind: "err", text: "载入失败: " + String(err.message || err) });
              });
          }

          function triggerClose() {
            if (!cur || busy) return;
            setBusy(true);
            setStatus({ kind: "busy", text: "正在关闭会话 " + basename(cur.target) + "…" });
            runWorkbenchAction("ig5_close", { target: cur.target, engine: cur.engine || "reverse" })
              .then(function () {
                setBusy(false);
                setStatus({ kind: "ok", text: "✓ 已安全关闭会话 " + basename(cur.target) });
                if (typeof props.onRefresh === "function") props.onRefresh();
              })
              .catch(function (err) {
                setBusy(false);
                setStatus({ kind: "err", text: "关闭失败: " + String(err.message || err) });
              });
          }

          function triggerJump() {
            var raw = String(jumpEa || "").trim();
            if (!raw || !cur) return;
            var ea = /^0x/i.test(raw) ? raw : ("0x" + raw);
            if (!/^0x[0-9a-f]{1,16}$/i.test(ea)) {
              setStatus({ kind: "err", text: "请输入合法的十六进制地址，例如 0x140001000" });
              return;
            }
            setStatus(null);
            if (typeof props.onJump === "function") props.onJump({ ea: ea });
          }

          return el("div", null,
            el("div", { className: "ig5-action-bar", "aria-label": "快捷控制栏" },
              el("span", { className: "ig5-chip " + approval.tone + " ig5-mono", title: approval.detail }, approval.label),
              activeBudgets.count > 0
                ? el("button", {
                    className: "ig5-btn ig5-btn-primary",
                    style: { background: "linear-gradient(90deg,#f59e0b,#ef4444)", borderColor: "#f59e0b", color: "#fff" },
                    disabled: busy,
                    title: "检测到会话设置了共享调用次数上限（如 20 次），点击无需新开会话直接恢复无限额度",
                    onClick: triggerUnlockQuota
                  }, "🔓 解除调用上限 (" + activeBudgets.count + ")")
                : el("span", { className: "ig5-chip read ig5-mono", title: "日常会话与子代理协作均默认不限工具调用次数" }, "♾️ 无限调用额度"),
              el("input", {
                className: "ig5-input ig5-mono",
                style: { flex: "1 1 240px", minWidth: 180 },
                "aria-label": "一键载入样本路径",
                placeholder: "输入二进制样本绝对路径 (PE / ELF / Mach-O / SO)，回车直接载入…",
                value: samplePath,
                onChange: function (e) { setSamplePath(e.target.value); },
                onKeyDown: function (e) { if (e.key === "Enter") triggerOpen(); }
              }),
              el("select", {
                className: "ig5-select ig5-mono",
                "aria-label": "一键载入引擎选择",
                value: openEng,
                onChange: function (e) { setOpenEng(e.target.value); }
              },
                el("option", { value: "reverse" }, "Reverse · 内置"),
                el("option", { value: "ghidra" }, "Ghidra · 深度静态"),
                el("option", { value: "xdec" }, "xdec · AArch64/Mach-O 内置")
              ),
              el("button", {
                className: "ig5-btn ig5-btn-primary",
                disabled: busy || !samplePath.trim(),
                onClick: triggerOpen
              }, busy ? "执行中…" : "⚡ 一键载入分析"),
              cur ? el("input", {
                ref: jumpRef,
                className: "ig5-input ig5-mono",
                style: { width: 146 },
                "aria-label": "快速跳转静态地址",
                placeholder: "跳转 EA [按 G]",
                value: jumpEa,
                onChange: function (e) { setJumpEa(e.target.value); },
                onKeyDown: function (e) { if (e.key === "Enter") triggerJump(); }
              }) : null,
              cur ? el("button", { className: "ig5-btn", disabled: !jumpEa.trim(), onClick: triggerJump }, "跳转 EA", el("kbd", { className: "ig5-kbd" }, "G")) : null,
              cur ? el("button", { className: "ig5-btn", disabled: busy, onClick: triggerClose }, "关闭会话") : null,
              el("button", { className: "ig5-btn", onClick: function () { if (typeof props.onRefresh === "function") props.onRefresh(); } }, "🔄 同步")
            ),
            status ? el("div", { role: "status", className: "ig5-toast-banner " + (status.kind === "err" ? "err" : status.kind === "ok" ? "ok" : "") }, status.text) : null
          );
        }

        /* ── AI 全自动任务进度与实时执行轨迹面板 (v1.6.0 Pro Mission Control) ── */
        var AI_PIPELINE_STAGES = [
          { id: "open", num: "01", label: "样本载入", desc: "引擎绑定 / 格式识别" },
          { id: "triage", num: "02", label: "静态分诊", desc: "熵值 / 加壳 / 导入指纹" },
          { id: "decompile", num: "03", label: "反编译 & CFG", desc: "伪代码 / 控制流 / IR" },
          { id: "dynamic", num: "04", label: "动调 / 仿真", desc: "x64dbg / Unicorn 脱壳" },
          { id: "verify", num: "05", label: "证据与报告", desc: "留痕审计 / 补丁验证" },
        ];
        function stageOrderOf(id) {
          for (var i = 0; i < AI_PIPELINE_STAGES.length; i++) if (AI_PIPELINE_STAGES[i].id === id) return i;
          return -1;
        }
        function inferStageFromTool(tool) {
          if (!tool) return "idle";
          if (tool === "ig5_open" || tool === "ig5_doctor" || tool === "ig5_status" || tool === "ig5_profile") return "open";
          if (tool === "ig5_scan" || tool === "ig5_fingerprint" || tool === "ig5_strings" || tool === "ig5_listing" || tool === "ig5_package") return "triage";
          if (tool === "ig5_funcs" || tool === "ig5_decompile" || tool === "ig5_cfg" || tool === "ig5_xrefs" || tool === "ig5_calls" || tool === "ig5_ir" || tool === "ig5_microcode" || tool === "ig5_slice" || tool === "ig5_stack" || tool === "ig5_switches" || tool === "ig5_vtables") return "decompile";
          if (tool === "ig5_dbg" || tool === "ig5_emulate" || tool === "ig5_app_observe" || tool === "ig5_capture" || tool === "ig5_capture_control") return "dynamic";
          return "verify";
        }
        function Ig5AiMissionControl(props) {
          var dash = props.dash || {};
          var session = props.currentSession || null;
          var runningJob = props.runningJob || null;
          var showTracePair = react.useState(true), showTrace = showTracePair[0], setShowTrace = showTracePair[1];
          var themePair = react.useState(function () {
            try { return document.documentElement.getAttribute("data-theme") === "light" ? "light" : "dark"; } catch (e) { return "dark"; }
          }), theme = themePair[0], setTheme = themePair[1];
          var snowPair = react.useState(function () {
            try { return typeof window.__ig5SnowEnabled === "function" ? window.__ig5SnowEnabled() : true; } catch (e) { return true; }
          }), snowOn = snowPair[0], setSnowOn = snowPair[1];
          react.useEffect(function () {
            function onSnowChanged(ev) { setSnowOn(Boolean(ev && ev.detail)); }
            try { window.addEventListener("ig5-snow-changed", onSnowChanged); } catch (e) {}
            return function () { try { window.removeEventListener("ig5-snow-changed", onSnowChanged); } catch (e) {} };
          }, []);
          var autoPair = react.useState({ running: false, activeStage: null, completed: {}, note: "", trace: [] }), autoState = autoPair[0], setAutoState = autoPair[1];

          function toggleTheme() {
            var next = theme === "dark" ? "light" : "dark";
            setTheme(next);
            try { document.documentElement.setAttribute("data-theme", next); } catch (e) {}
          }
          function toggleSnow() {
            try {
              if (typeof window.__ig5ToggleSnow === "function") setSnowOn(window.__ig5ToggleSnow());
              else setSnowOn(function (v) { return !v; });
            } catch (e) { setSnowOn(function (v) { return !v; }); }
          }

          function pushLocalTrace(entry) {
            setAutoState(function (prev) {
              var list = [entry].concat(prev.trace).slice(0, 16);
              return Object.assign({}, prev, { trace: list });
            });
          }

          function runAutoPipeline() {
            if (autoState.running || !session) return;
            var target = session.target;
            var eng = session.engine || "reverse";
            var tsNow = function () { return new Date().toISOString().slice(11, 19); };
            setAutoState({ running: true, activeStage: "triage", completed: { open: basename(target) + " · " + engineName(eng) }, note: "⚡ 正在全自动执行 静态分诊 → 函数发现 → 入口反编译…", trace: [] });
            var t0 = Date.now();
            function checkedResult(result) {
              if (!result || result.ok === false || result.isError === true) {
                var error = result && (result.error || result.message);
                throw new Error(error && (error.message || String(error)) || "工具未返回有效结果");
              }
              return result;
            }
            var triagePromise = eng === "xdec"
              ? Promise.resolve({ skipped: true, note: "xdec 只读通道直通函数发现" })
              : runWorkbenchAction("ig5_scan", { target: target, engine: eng }).then(checkedResult)
                .catch(function (e) { return { scanError: String(e.message || e) }; });
            triagePromise.then(function (scanRes) {
              var ms1 = Date.now() - t0;
              var scanError = scanRes.scanError;
              pushLocalTrace({ id: "loc-triage-" + Date.now(), ts: tsNow(), tool: eng === "xdec" ? "ig5_profile" : "ig5_scan", stage: "triage", target: basename(target), status: scanError ? "error" : "ok", durationMs: ms1, error: scanError, summary: scanError ? "" : scanRes.skipped ? "xdec 直通" : "分诊完成" });
              setAutoState(function (prev) {
                return Object.assign({}, prev, {
                  activeStage: "decompile",
                  scanError: scanError,
                  completed: scanError ? prev.completed : Object.assign({}, prev.completed, { triage: scanRes.skipped ? "xdec 直通" : "扫描完成 (" + ms1 + "ms)" }),
                  note: scanError ? "扫描失败，继续检索函数 · " + scanError : "⚡ 正在检索函数并反编译首条入口…",
                });
              });
              var t1 = Date.now();
              return runWorkbenchAction("ig5_funcs", { target: target, engine: eng, limit: 20 }).then(checkedResult).then(function (fnRes) {
                var fns = (fnRes && (fnRes.funcs || fnRes.functions || fnRes.rows)) || [];
                var first = fns.find(function (f) { return f && !f.is_lib && f.ea; }) || fns[0] || null;
                var ms2 = Date.now() - t1;
                pushLocalTrace({ id: "loc-funcs-" + Date.now(), ts: tsNow(), tool: "ig5_funcs", stage: "decompile", target: basename(target), ea: first && first.ea, status: "ok", durationMs: ms2, summary: "发现 " + fns.length + " 个函数" });
                if (!first || !first.ea) {
                  setAutoState(function (prev) {
                    return Object.assign({}, prev, {
                      running: false,
                      activeStage: null,
                      completed: Object.assign({}, prev.completed, { decompile: fns.length + " 函数" }),
                      note: scanError ? "部分完成 · 未找到入口函数，扫描失败 · " + scanError : "✓ 全自动分析完成（未检索到可反编译入口函数）",
                    });
                  });
                  return;
                }
                var t2 = Date.now();
                return runWorkbenchAction("ig5_decompile", { target: target, engine: eng, ea: first.ea }).then(checkedResult).then(function () {
                  var ms3 = Date.now() - t2;
                  pushLocalTrace({ id: "loc-dec-" + Date.now(), ts: tsNow(), tool: "ig5_decompile", stage: "decompile", target: basename(target), ea: first.ea, status: "ok", durationMs: ms3, summary: (first.name || first.ea) + " 已反编译" });
                  setAutoState(function (prev) {
                    return Object.assign({}, prev, {
                      running: false,
                      activeStage: null,
                      completed: Object.assign({}, prev.completed, { decompile: (first.name || first.ea) + " (" + ms3 + "ms)" }),
                      note: scanError ? "部分完成 · 已反编译 " + (first.name || first.ea) + "，扫描失败 · " + scanError
                        : "✓ 全自动流水线完成，已定位并反编译 " + (first.name || first.ea) + " (" + first.ea + ")",
                    });
                  });
                  if (typeof props.onNavigate === "function") props.onNavigate({ ea: first.ea, name: first.name || "" });
                  if (typeof props.onRefresh === "function") props.onRefresh();
                });
              });
            }).catch(function (err) {
              pushLocalTrace({ id: "loc-err-" + Date.now(), ts: tsNow(), tool: "auto_pipeline", stage: "decompile", target: basename(target), status: "error", durationMs: 0, error: String(err.message || err) });
              setAutoState(function (prev) {
                return Object.assign({}, prev, { running: false, activeStage: null, stopped: true, note: "✗ 自动流水线中断 · " + String(err.message || err) + (prev.scanError ? " · 扫描失败 · " + prev.scanError : "") });
              });
            });
          }

          var dashRecent = Array.isArray(dash.recent) ? dash.recent : [];
          var runningDetail = dash.runningDetail || (dash.running ? { tool: dash.running, stage: inferStageFromTool(dash.running), target: session ? basename(session.target) : null } : null);
          var isBusy = Boolean(autoState.running || runningDetail || runningJob);
          var activeStage = autoState.activeStage || (runningDetail && runningDetail.stage) || (runningJob ? "open" : null);

          var doneMap = Object.assign({}, autoState.completed);
          if (session) doneMap.open = basename(session.target) + " · " + engineName(session.engine);
          for (var r = 0; r < dashRecent.length; r++) {
            var item = dashRecent[r];
            if (item && item.status === "ok" && item.stage && !doneMap[item.stage]) {
              doneMap[item.stage] = item.tool + (item.durationMs != null ? " (" + item.durationMs + "ms)" : "");
            }
          }
          if (dash.last && !activeStage) {
            var lastSt = inferStageFromTool(dash.last);
            if (lastSt !== "idle" && !doneMap[lastSt]) doneMap[lastSt] = dash.last;
          }

          // Earlier dashboard entries must not override this run's failures.
          if (autoState.scanError) delete doneMap.triage;
          if (autoState.stopped) delete doneMap.decompile;
          var hasFailure = autoState.scanError || autoState.stopped;
          var doneCount = 0;
          for (var si = 0; si < AI_PIPELINE_STAGES.length; si++) {
            if (doneMap[AI_PIPELINE_STAGES[si].id]) doneCount += 1;
          }
          var pct = isBusy ? Math.max(18, Math.min(92, Math.round(((doneCount + 0.5) / AI_PIPELINE_STAGES.length) * 100))) : Math.round((doneCount / AI_PIPELINE_STAGES.length) * 100);
          var mergedTrace = autoState.trace.concat(dashRecent).slice(0, 6);

          var headline = isBusy
            ? (autoState.note || ("⚡ AI 正在执行 " + ((runningDetail && runningDetail.tool) || (runningJob && runningJob.label) || "分析任务") + (runningDetail && runningDetail.ea ? " @ " + runningDetail.ea : "")))
            : (autoState.note || (session ? ("AI 全自动逆向流水线 · 当前样本 " + basename(session.target) + (dash.last ? " · 最近执行 " + dash.last : "")) : "AI 全自动逆向引擎就绪 · 载入样本或等待 Agent 下发任务"));

          return el("div", { className: "ig5-mission", "aria-label": "AI 全自动逆向实时进度面板" },
            el("div", { className: "ig5-mission-head" },
              el("div", { className: "ig5-mission-title" },
                el("span", {
                  className: "ig5-dot " + (isBusy ? "ig5-pulse" : ""),
                  style: {
                    width: 8, height: 8,
                    background: hasFailure ? "var(--dsw-alias-state-danger-primary, #f87171)" : isBusy ? "var(--dsw-alias-brand-primary, #38bdf8)" : (session ? "var(--dsw-alias-state-success-primary, #34d399)" : "var(--dsw-alias-label-tertiary, #64748b)"),
                    boxShadow: isBusy ? "0 0 10px var(--dsw-alias-brand-primary, #38bdf8)" : "none"
                  }
                }),
                el("span", null, headline),
                el("span", { className: "ig5-chip ig5-mono " + (hasFailure ? "write" : isBusy ? "read" : "success") }, isBusy ? ("执行中 " + pct + "%") : ("进度 " + pct + "%"))
              ),
              el("div", { style: { display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" } },
                session ? el("button", {
                  className: "ig5-btn ig5-btn-cyber",
                  disabled: autoState.running,
                  title: "一键全自动依次执行：静态分诊 → 核心函数发现 → 入口反编译并自动聚焦代码与控制流图",
                  onClick: runAutoPipeline
                }, autoState.running ? "⚡ 流水线运行中…" : "🚀 一键全自动逆向") : null,
                el("button", {
                  className: "ig5-btn",
                  title: "开启/关闭背景飘雪与冰晶动效",
                  onClick: toggleSnow
                }, snowOn ? "❄ 飘雪" : "❄ 已关"),
                el("button", {
                  className: "ig5-btn",
                  title: "切换暗色/亮色极简主题",
                  onClick: toggleTheme
                }, theme === "dark" ? "☀ 亮色" : "☾ 暗色"),
                el("button", {
                  className: "ig5-btn",
                  onClick: function () { setShowTrace(function (v) { return !v; }); }
                }, showTrace ? "隐藏轨迹" : "展开轨迹 (" + mergedTrace.length + ")")
              )
            ),
            el("div", { className: "ig5-mission-bar" },
              el("div", { className: "ig5-mission-bar-fill" + (isBusy ? " active" : ""), style: { width: Math.max(4, pct) + "%" } })
            ),
            el("div", { className: "ig5-stepper" },
              AI_PIPELINE_STAGES.map(function (st) {
                var isAct = activeStage === st.id;
                var failure = (st.id === "triage" && autoState.scanError) || (st.id === "decompile" && autoState.stopped && "执行中断");
                var isDone = !isAct && !failure && Boolean(doneMap[st.id]);
                var subText = failure || (isAct
                  ? ((runningDetail && runningDetail.tool) || "执行中…")
                  : (doneMap[st.id] || st.desc));
                return el("div", { key: st.id, className: "ig5-step" + (isAct ? " active" : isDone ? " done" : "") },
                  el("span", { className: "ig5-step-num ig5-mono" }, failure ? "✗" : isDone ? "✓" : isAct ? "⚡" : st.num),
                  el("div", { className: "ig5-step-body" },
                    el("div", { className: "ig5-step-name" }, st.label),
                    el("div", { className: "ig5-step-sub ig5-mono", title: subText }, subText)
                  )
                );
              })
            ),
            showTrace ? el("div", { className: "ig5-trace-feed ig5-mono" },
              runningDetail ? el("div", { className: "ig5-trace-row" },
                el("span", { className: "ig5-chip read" }, "⚡ RUN"),
                el("strong", null, runningDetail.tool),
                el("span", null, (runningDetail.target || "") + (runningDetail.ea ? " @ " + runningDetail.ea : "") + " · 正在执行…")
              ) : null,
              mergedTrace.length
                ? mergedTrace.map(function (tr, idx) {
                    return el("div", { key: tr.id || idx, className: "ig5-trace-row" },
                      el("span", { style: { opacity: 0.65 } }, "[" + (tr.ts || "--:--:--") + "]"),
                      el("span", { className: "ig5-chip " + (tr.status === "error" ? "write" : "success") }, tr.status === "error" ? "✗ ERR" : "✓ OK"),
                      el("strong", null, tr.tool),
                      el("span", { style: { overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" } },
                        (tr.target ? tr.target + " " : "") + (tr.ea ? "@ " + tr.ea + " " : "") + (tr.summary || tr.error || "")
                      ),
                      tr.durationMs != null ? el("span", { style: { marginLeft: "auto", opacity: 0.7 } }, tr.durationMs + "ms") : null
                    );
                  })
                : el("div", { className: "ig5-trace-row" },
                    el("span", { className: "ig5-chip" }, "IDLE"),
                    el("span", null, "实时 AI 执行轨迹将在此滚动显示每次工具调用的阶段、目标地址与耗时（点击「🚀 一键全自动逆向」或由 Agent 下达任务即可实时追踪）。")
                  )
            ) : null
          );
        }

        /* ── 核心工作台主界面 (Professional Workbench) ── */
        function Ig5Workbench(props) {
          useStyleOnce();
          var refreshNoncePair = react.useState(0);
          var refreshNonce = refreshNoncePair[0], setRefreshNonce = refreshNoncePair[1];
          function bumpRefresh() { setRefreshNonce(function (n) { return n + 1; }); }
          var feed = useJobsFeed(refreshNonce);
          var dash = useDash(props);

          var activeTabState = react.useState("funcs");
          var activeTab = activeTabState[0];
          var setActiveTab = activeTabState[1];

          var allSessions = (feed && feed.sessions) || [];
          var sessions = allSessions.filter(function (s) { return s.alive && s.engine !== "x64dbg"; });
          var currentTargetState = react.useState(null);
          var selectedIdentity = currentTargetState[0];
          var setSelectedIdentity = currentTargetState[1];
          var currentSession = sessions.find(function (s) { return sessionIdentity(s) === selectedIdentity; }) || sessions[0] || null;
          var selectedTarget = currentSession && currentSession.target;
          var engine = (currentSession && currentSession.engine) || (feed && feed.config && feed.config.engine) || "reverse";
          var currentIdentity = currentSession ? sessionIdentity(currentSession) : "none";
          // Polling can miss a close/reopen interval; a new database owner must remount every static result view.
          var viewKey = JSON.stringify([currentIdentity, currentSession && currentSession.projectId || "", currentSession && currentSession.artifactId || "legacy", currentSession && currentSession.sha256 || "", currentSession && currentSession.provider || "", currentSession && currentSession.attachmentId || "", currentSession && currentSession.dbRevision || 0]);
          var focusPair = react.useState(null), focus = focusPair[0], setFocus = focusPair[1];
          var focusNoticePair = react.useState(""), focusNotice = focusNoticePair[0], setFocusNotice = focusNoticePair[1];
          var focusCounter = react.useRef(0);
          var visibleFocus = focus && (!focus.artifactId || (currentSession && focus.artifactId === currentSession.artifactId)) && (!focus.projectId || (currentSession && focus.projectId === currentSession.projectId)) ? focus : null;

          react.useEffect(function () {
            if (currentSession && currentIdentity !== selectedIdentity) setSelectedIdentity(currentIdentity);
          }, [currentIdentity, selectedIdentity]);

          function acceptFocus(location) {
            var match = sessions.find(function (s) { return (s.engine || "reverse") === location.engine && normalizedTarget(s.target) === normalizedTarget(location.target) && (!location.artifactId || s.artifactId === location.artifactId) && (!location.projectId || s.projectId === location.projectId); });
            if (!match) { setFocusNotice("导航位置与当前已打开的引擎/样本身份不匹配，请先打开对应样本。"); return; }
            setSelectedIdentity(sessionIdentity(match)); setActiveTab("funcs"); setFocusNotice("");
            setFocus(Object.assign({}, location, { token: ++focusCounter.current }));
          }
          function navigate(location) {
            var request = Object.assign({ v: 1, target: selectedTarget, engine: engine, projectId: currentSession && currentSession.projectId, artifactId: currentSession && currentSession.artifactId }, location);
            var parsed = parseWorkbenchFocus(JSON.stringify(request));
            if (!parsed) { setFocusNotice("该位置缺少明确的静态地址，无法导航。"); return; }
            if (typeof props.openView === "function") props.openView("ig5", Object.assign({ kind: IG5_FOCUS_KIND }, parsed));
            else acceptFocus(parsed);
          }
          react.useEffect(function () {
            var request = props.viewRequest;
            if (!request || request.view !== "ig5" || !feed) return;
            var parsed = parseWorkbenchFocus(request.focus);
            if (parsed) acceptFocus(parsed);
            else if (request.focus && !isOpenOnlyFocus(request.focus)) setFocusNotice("无法识别地址导航请求；仅接受带引擎与样本的静态 VA。");
            if (typeof props.completeViewRequest === "function") props.completeViewRequest();
          }, [props.viewRequest && props.viewRequest.focus, !!feed]);

          var jobs = (feed && feed.jobs) || [];
          var runningJobs = jobs.filter(function (j) { return j.state === "running"; });

          return el(
            "div",
            { className: "ig5-root" },
            // 1. 全局概览与状态磁贴卡片
            el(Ig5OverviewCard, {
              config: feed && feed.config,
              currentSession: currentSession,
              sessions: sessions,
              selectedIdentity: currentIdentity,
              onSelectTarget: function (identity) { setSelectedIdentity(identity); setFocus(null); setFocusNotice(""); },
              runningCount: runningJobs.length,
              runningJob: runningJobs[0] || null,
              dash: dash,
            }),
            // 1a. AI 全自动逆向实时进度与轨迹控制中心 (Mission Control)
            el(Ig5AiMissionControl, {
              currentSession: currentSession,
              runningJob: runningJobs[0] || null,
              dash: dash,
              onNavigate: navigate,
              onRefresh: bumpRefresh,
            }),
            // 1b. 全自动快捷控制栏（一键打开样本、地址跳转、关闭会话）
            el(Ig5QuickActionBar, {
              config: feed && feed.config,
              currentSession: currentSession,
              defaultEngine: engine,
              activeBudgets: feed && feed.activeBudgets,
              onRefresh: bumpRefresh,
              onJump: navigate,
            }),
            el(Ig5EnvironmentCard, { config: feed && feed.config }),
            // 2. 领域分段胶囊导航栏 (.ig5-kinds)
            el(
              "div",
              { style: { marginBottom: 12, display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 8 } },
              el(Ig5NavTabs, {
                activeTab: activeTab,
                onSelectTab: function (tab) { setActiveTab(tab); setFocusNotice(""); },
                nFuncs: (currentSession && currentSession.n_funcs) || null,
              }),
              el("div", { className: "ig5-card-sub ig5-mono" },
                selectedTarget ? engineName(engine) + " · " + basename(selectedTarget) + " · 修订 " + ((currentSession && currentSession.dbRevision) || 0) : "等待静态样本载入 (ig5_open)"
              )
            ),
            // 3. 对应能力域工作区视图
            focusNotice ? el("p", { className: "ig5-error", role: "status" }, focusNotice) : null,
            activeTab === "funcs" && el(Ig5FunctionsView, { key: viewKey, target: selectedTarget, engine: engine, session: currentSession, focus: visibleFocus, onNavigate: navigate, onRefreshFeed: bumpRefresh }),
            activeTab === "unpack" && el(Ig5UnpackView, { key: viewKey, target: selectedTarget, engine: engine, onRefreshFeed: bumpRefresh, onSwitchTab: setActiveTab }),
            activeTab === "strings" && el(Ig5StringsView, { key: viewKey, target: selectedTarget, engine: engine, session: currentSession, onNavigate: navigate }),
            activeTab === "listing" && el(Ig5ListingView, { key: viewKey, target: selectedTarget, engine: engine, session: currentSession, inputActions: props.inputActions }),
            activeTab === "scan" && el(Ig5ScanView, { key: viewKey, target: selectedTarget, engine: engine, session: currentSession }),
            activeTab === "analysis" && el(Ig5AnalysisView, { key: viewKey, target: selectedTarget, engine: engine, inputActions: props.inputActions }),
            activeTab === "investigation" && el(Ig5InvestigationView, { key: viewKey, target: selectedTarget, engine: engine, session: currentSession, inputActions: props.inputActions }),
            activeTab === "capture" && el(Ig5CaptureView, { inputActions: props.inputActions }),
            activeTab === "patches" && el(Ig5PatchesView, { key: viewKey, target: selectedTarget, engine: engine, onRefreshFeed: bumpRefresh }),
            activeTab === "runtime" && el(Ig5RuntimeView, { sessions: allSessions.filter(function (s) { return s.engine === "x64dbg"; }), staticTarget: selectedTarget, refresh: feed && feed.now, onRefreshFeed: bumpRefresh }),
            activeTab === "tools" && el(Ig5ToolsMatrixView, { dash: dash, session: currentSession, feed: feed })
          );
        }

        function Ig5EnvironmentCard(props) {
          var config = props.config;
          if (!config || !config.host) return null;
          var host = config.host, engines = Array.isArray(config.engines) ? config.engines : [];
          return el("div", { className: "ig5-card ig5-environment" },
            el("div", { className: "ig5-card-title" }, el("b", null, "本机执行环境"),
              el("span", { className: "ig5-chip " + (host.supported ? "read" : "warn") }, host.id || "待确认")),
            el("p", { className: "ig5-card-sub" }, host.supported ? "分析引擎在当前宿主设备执行；能力以下列实际可用状态为准。" : "当前宿主尚无匹配的本地引擎执行方案。移动界面可用不代表引擎已移植。"),
            el("div", { className: "ig5-form-row" }, engines.map(function (engine) {
              var failed = engine.id === "reverse" && engine.readiness === "startup-failed";
              var builtin = engine.id === "reverse" && engine.provider === "ghidra" && engine.distribution === "bundled";
              var pending = engine.id === "reverse" && engine.available && engine.runtimeReady !== true;
              return el("span", { key: engine.id, className: "ig5-chip " + (engine.available && !failed && !pending ? "read" : "warn") },
                (engine.label || engineName(engine.id)) + " · " + (failed ? "启动失败" : engine.available ? (pending ? builtin ? "待启动验证" : "已发现，待验证" : "可用") : "不可用") + (engine.source === "bundled" && !builtin ? " · 随包" : ""));
            })),
            engines.some(function (engine) { return engine.id === "reverse" && engine.provider === "ghidra" && engine.distribution === "bundled"; }) ? el("p", { className: "ig5-card-sub" }, "Reverse 内置分析由五代核心与 Ghidra 提供；本机扩展可按配置单独启用。") : null,
            engines.filter(function (engine) { return engine.reason && (!engine.available || engine.id === "reverse"); }).map(function (engine) {
              return el("p", { key: engine.id, className: "ig5-card-sub" }, (engine.label || engineName(engine.id)) + ": " + String(engine.reason).slice(0, 300));
            }));
        }

        /* ── 全局概览卡片 (Overview & Stat Tiles) ── */
        function Ig5RuntimeView(props) {
          var sessions = props.sessions || [], selectedPair = react.useState(null), selected = selectedPair[0], setSelected = selectedPair[1];
          var session = sessions.find(function (item) { return sessionIdentity(item) === selected; }) || sessions[0];
          var scopeKey = session ? sessionIdentity(session) + ":" + (session.artifactId || "legacy") + ":" + (session.attachmentId || "") : "none";
          var statePair = react.useState({ scope: null, loading: false, data: null, error: null }), state = statePair[0], setState = statePair[1];
          var manualRefreshPair = react.useState(0), manualRefresh = manualRefreshPair[0], setManualRefresh = manualRefreshPair[1];
          var dbgTargetPair = react.useState(""), dbgTarget = dbgTargetPair[0], setDbgTarget = dbgTargetPair[1];
          var bptRvaPair = react.useState(""), bptRva = bptRvaPair[0], setBptRva = bptRvaPair[1];
          var antiDbgPair = react.useState("scyllahide-vmp-sp"), antiDbg = antiDbgPair[0], setAntiDbg = antiDbgPair[1];
          var dbgStatusPair = react.useState(null), dbgStatus = dbgStatusPair[0], setDbgStatus = dbgStatusPair[1];
          var dbgBusyPair = react.useState(false), dbgBusy = dbgBusyPair[0], setDbgBusy = dbgBusyPair[1];
          var liveResultPair = react.useState(null), liveResult = liveResultPair[0], setLiveResult = liveResultPair[1];

          react.useEffect(function () {
            var alive = true;
            if (!session) { setState({ scope: scopeKey, loading: false, data: null, error: null }); return; }
            setState(function (old) { return { scope: scopeKey, loading: true, data: old.scope === scopeKey ? old.data : null, error: null }; });
            readData("debug_state", session.target, {}, "x64dbg").then(function (data) { if (alive) setState({ scope: scopeKey, loading: false, data: data, error: null }); }).catch(function (error) { if (alive) setState({ scope: scopeKey, loading: false, data: null, error: String(error.message || error) }); });
            return function () { alive = false; };
          }, [scopeKey, props.refresh, manualRefresh]);

          var visibleState = state.scope === scopeKey ? state : { loading: !!session, data: null, error: null };
          var data = visibleState.data || {};
          var effectiveTarget = String(dbgTarget || (session && session.target) || props.staticTarget || "").trim();
          var activeRegs = (liveResult && liveResult.target === effectiveTarget && liveResult.regs) || data.regs || null;

          function dispatchDbg(op, extra) {
            if (!effectiveTarget || dbgBusy) return;
            setDbgBusy(true);
            setDbgStatus({ kind: "busy", text: "🐞 正在执行无头 x64dbg 指令: " + op + " (" + basename(effectiveTarget) + ")…" });
            var payload = Object.assign({ op: op, target: effectiveTarget }, extra || {});
            runWorkbenchAction("ig5_dbg", payload)
              .then(function (res) {
                setDbgBusy(false);
                setLiveResult({ target: effectiveTarget, op: op, regs: res && res.regs || null, raw: res });
                setDbgStatus({ kind: "ok", text: "✓ x64dbg " + op + " 完成" + (res && res.state ? " · 状态: " + res.state : "") });
                setManualRefresh(function (n) { return n + 1; });
                if (typeof props.onRefreshFeed === "function") props.onRefreshFeed();
              })
              .catch(function (err) {
                setDbgBusy(false);
                setDbgStatus({ kind: "err", text: "x64dbg " + op + " 失败: " + String(err.message || err) });
              });
          }

          return el("div", null,
            el("div", { className: "ig5-card" },
              el("div", { className: "ig5-card-title" }, el("b", null, "x64dbg · 最近运行态快照"), el("span", { className: "ig5-chip read" }, "只读缓存")),
              el("p", { className: "ig5-card-sub" }, "上方快照卡仅读取已缓存的运行态证据，挂载时不自动启动或步进样本；下方控制台的操作受宿主策略限制。"),
              sessions.length > 1 ? el("select", { className: "ig5-select", "aria-label": "运行态会话", value: sessionIdentity(session), onChange: function (e) { setSelected(e.target.value); } }, sessions.map(function (item) { return el("option", { key: sessionIdentity(item), value: sessionIdentity(item) }, basename(item.target)); })) : null,
              !session ? el("p", { className: "ig5-card-sub" }, "没有已登记的 x64dbg 运行态会话。") : el("p", { className: "ig5-mono" }, basename(session.target) + " · " + (typeof data.state === "string" ? data.state : "状态见快照") + " · run " + (data.runId || "—") + " · stop " + (data.stopSeq == null ? "—" : data.stopSeq)),
              visibleState.loading ? el("p", { role: "status" }, "读取最近快照…") : null,
              visibleState.error ? el("p", { className: "ig5-error", role: "alert" }, visibleState.error) : null,
              data.note ? el("p", { className: "ig5-card-sub" }, data.note) : null,
              activeRegs && typeof activeRegs === "object" ? el("div", { className: "ig5-reg-grid", "aria-label": "寄存器快照矩阵" },
                Object.keys(activeRegs).slice(0, 24).map(function (reg) {
                  return el("div", { key: reg, className: "ig5-reg-cell ig5-mono" },
                    el("span", { style: { color: "var(--dsw-alias-brand-primary)", fontWeight: 600 } }, String(reg).toUpperCase()),
                    el("span", { style: { overflow: "hidden", textOverflow: "ellipsis" } }, String(activeRegs[reg]))
                  );
                })
              ) : null,
              visibleState.data ? el("pre", { className: "ig5-code-box ig5-mono" }, JSON.stringify(visibleState.data, null, 2).slice(0, 64000)) : null),
            el("div", { className: "ig5-card" },
              el("div", { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🐞 x64dbg 无头动态调试控制台"),
                el("span", { className: "ig5-chip success ig5-mono" }, "按宿主策略执行")
              ),
              el("p", { className: "ig5-card-sub" }, "仅在受控环境中对已授权的样本副本进行调试。"),
              el("div", { className: "ig5-form-row" },
                el("input", {
                  className: "ig5-input ig5-mono",
                  style: { flex: "1 1 260px" },
                  "aria-label": "调试目标可执行文件路径",
                  placeholder: (session && session.target) || props.staticTarget || "输入待调试 PE 样本路径 (C:\\...\\sample.exe)",
                  value: dbgTarget,
                  onChange: function (e) { setDbgTarget(e.target.value); }
                }),
                el("input", {
                  className: "ig5-input ig5-mono",
                  style: { width: 150 },
                  "aria-label": "断点 RVA 地址",
                  placeholder: "断点 RVA (如 0x1000)",
                  value: bptRva,
                  onChange: function (e) { setBptRva(e.target.value); }
                }),
                el("button", {
                  className: "ig5-btn",
                  disabled: dbgBusy || !effectiveTarget || !bptRva.trim(),
                  onClick: function () { dispatchDbg("bpt", { rva: bptRva.trim() }); }
                }, "🎯 设 RVA 断点")
              ),
              el("div", { className: "ig5-form-row" },
                el("select", {
                  className: "ig5-select ig5-mono",
                  "aria-label": "反反调试隐身档位",
                  value: antiDbg,
                  onChange: function (e) { setAntiDbg(e.target.value); }
                },
                  el("option", { value: "scyllahide-vmp-sp" }, "🛡️ ScyllaHide · VMP 3.9+ / Safengine 强隐身"),
                  el("option", { value: "scyllahide-protector-stealth" }, "🛡️ ScyllaHide · Protector 隐身"),
                  el("option", { value: "scyllahide-standard" }, "🛡️ ScyllaHide · 标准反调试隐藏"),
                  el("option", { value: "none" }, "原生模式 (无反反调试)")
                ),
                el("button", { className: "ig5-btn ig5-btn-primary", disabled: dbgBusy || !effectiveTarget, onClick: function () { dispatchDbg("start", antiDbg !== "none" ? { anti_debug_profile: antiDbg } : {}); } }, "▶ 启动调试 (Start)"),
                el("button", { className: "ig5-btn", disabled: dbgBusy || !effectiveTarget, onClick: function () { dispatchDbg("cont"); } }, "⏩ 继续运行 (Cont)"),
                el("button", { className: "ig5-btn", disabled: dbgBusy || !effectiveTarget, onClick: function () { dispatchDbg("stepover"); } }, "⤵ 单步步过 (StepOver)"),
                el("button", { className: "ig5-btn", disabled: dbgBusy || !effectiveTarget, onClick: function () { dispatchDbg("step"); } }, "⤵ 单步步入 (Step)"),
                el("button", { className: "ig5-btn", disabled: dbgBusy || !effectiveTarget, onClick: function () { dispatchDbg("regs"); } }, "📊 读取寄存器 (Regs)"),
                el("button", {
                  className: "ig5-btn",
                  disabled: dbgBusy || !effectiveTarget,
                  title: "在当前暂停点（如 OEP）导出主模块内存映像并自动重对齐 PE 节表、ASLR ImageBase 与入口点 RVA",
                  onClick: function () {
                    var ctxBase = (liveResult && liveResult.raw && liveResult.raw.context && (liveResult.raw.context.mainModuleBase || liveResult.raw.context.moduleBase)) || (data.context && (data.context.mainModuleBase || data.context.moduleBase)) || (liveResult && liveResult.raw && liveResult.raw.imageBase) || "0x140000000";
                    dispatchDbg("dump_mem", { ea: ctxBase, size: 1048576, pe_rebuild: true });
                  }
                }, "💾 OEP 转储重建 PE"),
                el("button", { className: "ig5-btn", disabled: dbgBusy || !effectiveTarget, onClick: function () { dispatchDbg("stop"); } }, "⏹ 停止并清理 (Stop)")
              ),
              liveResult && liveResult.raw && liveResult.raw.peRebuiltPath ? el("div", { className: "ig5-form-row", style: { marginTop: 8 } },
                el("span", { className: "ig5-chip success ig5-mono" }, "✓ 已生成重建 PE: " + basename(liveResult.raw.peRebuiltPath)),
                el("button", {
                  className: "ig5-btn ig5-btn-primary",
                  disabled: dbgBusy,
                  onClick: function () {
                    var dumpFile = liveResult.raw.peRebuiltPath;
                    setDbgBusy(true);
                    runWorkbenchAction("ig5_open", { path: dumpFile, engine: "reverse" })
                      .then(function () {
                        setDbgBusy(false);
                        setDbgStatus({ kind: "ok", text: "✓ 已将转储重建 PE 载入静态逆向引擎: " + basename(dumpFile) });
                        if (typeof props.onRefreshFeed === "function") props.onRefreshFeed();
                      })
                      .catch(function (err) {
                        setDbgBusy(false);
                        setDbgStatus({ kind: "err", text: "载入重建 PE 失败: " + String(err.message || err) });
                      });
                  }
                }, "🚀 一键载入重建 PE 到静态引擎")
              ) : null,
              dbgStatus ? el("div", { role: "status", className: "ig5-toast-banner " + (dbgStatus.kind === "err" ? "err" : dbgStatus.kind === "ok" ? "ok" : "") }, dbgStatus.text) : null,
              liveResult && liveResult.target === effectiveTarget && liveResult.raw ? el("details", { style: { marginTop: 8 } },
                el("summary", { className: "ig5-card-sub" }, "最近一次交互控制返回 (" + liveResult.op + ")"),
                el("pre", { className: "ig5-code-box ig5-mono", style: { maxHeight: 240 } }, JSON.stringify(liveResult.raw, null, 2).slice(0, 16000))
              ) : null
            )
          );
        }
        function Ig5HexPatternOverlay(props) {
          var presetPair = react.useState("pe_dos_nt"), preset = presetPair[0], setPreset = presetPair[1];
          var resPair = react.useState(null), decoded = resPair[0], setDecoded = resPair[1];
          var hex = String(props.hex || "").replace(/[^0-9a-fA-F]/g, "").slice(0, 1024);
          react.useEffect(function () {
            if (!hex || hex.length < 8) { setDecoded(null); return; }
            var alive = true;
            var q = new URLSearchParams({ type: "hexpat", preset: preset, hex: hex });
            fetch("/ig5-data?" + q.toString()).then(function (r) { return r.json(); }).then(function (env) {
              if (alive) setDecoded(env && env.data ? env.data : null);
            }).catch(function () { if (alive) setDecoded(null); });
            return function () { alive = false; };
          }, [hex, preset]);
          var fields = decoded && Array.isArray(decoded.fields) ? decoded.fields : [];
          return el("div", { className: "ig5-card", style: { marginTop: 10 } },
            el("div", { className: "ig5-card-title" },
              el("span", { className: "ig5-card-title-text" }, "🧩 ImHex (.hexpat) 声明式结构模板叠加"),
              el("select", { className: "ig5-select", "aria-label": "hexpat 模板", value: preset, onChange: function (e) { setPreset(e.target.value); } },
                el("option", { value: "pe_dos_nt" }, "PE DOS Header"),
                el("option", { value: "elf64_hdr" }, "ELF64 Header"),
                el("option", { value: "macho64_hdr" }, "Mach-O 64 Header"),
                el("option", { value: "zip_local" }, "ZIP Local Header"),
                el("option", { value: "png_hdr" }, "PNG IHDR")
              )
            ),
            fields.length ? el("div", { style: { display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(220px, 1fr))", gap: 6, maxHeight: 200, overflowY: "auto" } },
              fields.map(function (f, i) {
                return el("div", { key: i, className: "ig5-mono", style: { fontSize: 11, padding: "4px 8px", borderLeft: "3px solid " + (f.color || "#38bdf8"), background: "rgba(15,23,42,0.35)", borderRadius: 4 } },
                  el("div", { style: { fontWeight: 600 } }, f.name + " (" + f.type + ")"),
                  el("div", { className: "ig5-card-sub" }, f.offsetHex + " · " + String(f.valueHex || f.value))
                );
              })
            ) : el("div", { className: "ig5-card-sub" }, "选择模板以按字段高亮解析当前十六进制窗口。")
          );
        }
        function Ig5IrView(props) {
          var levelPair = react.useState("high"), level = levelPair[0], setLevel = levelPair[1];
          var pair = react.useState({ loading: true, data: null, error: null }), state = pair[0], setState = pair[1];
          // Status polling updates uptime/progress; only evidence identity changes invalidate native IR.
          var readScope = (props.engine || "reverse") + "\n" + normalizedTarget(props.target) + "\n" + props.ea + "\n" + level + "\n" + JSON.stringify([props.session && props.session.key].concat(readIdentityFields.map(function (field) { return props.session && props.session[field]; })));
          react.useEffect(function () {
            var alive = true; setState({ scope: readScope, loading: true, data: null, error: null });
            var type = level === "deobfuscate" ? "microcode" : level === "ir_sync" ? "ir_sync" : "ir";
            var query = level === "deobfuscate" ? { ea: props.ea, action: "deobfuscate", max_steps: 100000, max_evidence: 128 } : level === "ir_sync" ? { ea: props.ea } : { ea: props.ea, level: level, limit: 120 };
            readData(type, props.target, query, props.engine, props.session).then(function (data) { if (alive) setState({ scope: readScope, loading: false, data: data, error: null }); }).catch(function (error) { if (alive) setState({ scope: readScope, loading: false, data: null, error: String(error.message || error) }); });
            return function () { alive = false; };
          }, [readScope]);
          if (state.scope !== readScope) state = { loading: true, data: null, error: null };
          var serialized = state.data ? JSON.stringify(state.data, null, 2) : "";
          var overlay = state.data && state.data.deobfuscation, summary = null;
          if (level === "deobfuscate" && !state.loading && !state.error) {
            if (overlay && typeof overlay === "object" && !Array.isArray(overlay)) {
              var scalar = function (value) { return typeof value === "string" || typeof value === "number" && Number.isFinite(value) ? String(value).slice(0, 160) : "未提供"; };
              var count = function (value) { return Array.isArray(value) ? String(value.length) : "未提供"; };
              var branches = Array.isArray(overlay.branchDecisions) ? overlay.branchDecisions : [];
              var routes = Array.isArray(overlay.dispatcherRoutes) ? overlay.dispatcherRoutes : [];
              var branchLines = branches.slice(0, 8).map(function (item) {
                if (!item || typeof item !== "object") return "分支证据不可读";
                return "块 " + scalar(item.block) + " @ " + scalar(item.ea) + "：条件 " + scalar(item.condition) + " → 块 " + scalar(item.destination) + "；排除 " + (Array.isArray(item.discarded) ? item.discarded.slice(0, 8).map(scalar).join(", ") || "无" : "未提供");
              });
              var routeLines = routes.slice(0, 8).map(function (item) {
                if (!item || typeof item !== "object") return "路径证据不可读";
                var steps = Array.isArray(item.path) ? item.path.slice(0, 8).map(function (step) { return step && typeof step === "object" ? scalar(step.block) + " → " + scalar(step.destination) + " (条件 " + scalar(step.condition) + ")" : "未提供"; }).join("；") : "未提供";
                var assignments = Array.isArray(item.stateEvidence) ? item.stateEvidence.slice(0, 8).map(function (assignment) { return assignment && typeof assignment === "object" ? "SSA " + scalar(assignment.ssa) + " = " + scalar(assignment.value) + " / " + scalar(assignment.width) + " 位" : "未提供"; }).join("；") : "未提供";
                return "入口 " + scalar(item.predecessor) + " → 分发器 " + scalar(item.dispatcher) + " → 目标 " + scalar(item.destination) + "\n  路径：" + steps + (item.pathTruncated === true || Array.isArray(item.path) && item.path.length > 8 ? " [路径已截断]" : "") + "\n  状态：" + assignments + (item.stateEvidenceTruncated === true || Array.isArray(item.stateEvidence) && item.stateEvidence.length > 8 ? " [赋值已截断]" : "");
              });
              summary = el("section", { className: "ig5-card", "aria-label": "去混淆结论摘要" },
                el("div", { className: "ig5-card-title" }, el("b", null, "去混淆结论"), el("span", { className: "ig5-chip read" }, "只读证据")),
                el("p", { className: "ig5-card-sub" }, "算法：" + scalar(overlay.algorithm) + " · 分析范围：" + (overlay.partial === true ? "不完整" : overlay.partial === false ? "完整" : "未提供") + " · 证据截断：" + (overlay.evidenceTruncated === true ? "是" : overlay.evidenceTruncated === false ? "否" : "未提供")),
                el("p", null, "已返回分支证明：" + count(overlay.branchDecisions) + " · 不可达块：" + count(overlay.unreachableBlocks) + " · 分发器路径：" + count(overlay.dispatcherRoutes) + " · 未决项：" + count(overlay.unresolved)),
                el("p", null, "局部表达式化简：" + count(overlay.expressionSimplifications) + " · 间接目标依赖切片：" + count(overlay.indirectTransfers)),
                el("p", { className: "ig5-card-sub" }, overlay.partial === true ? "全局控制流证明保留为未知；局部表达式等价仅说明指定 SSA 运算，不能推出完整函数恢复。返回 0 条不代表不存在相应行为。" : "数量按返回证据计；截断时不能作为总量。局部表达式与分发器路径不代表已改写程序或完成运行验证。"),
                branches.length ? el("div", null, el("b", null, "分支证明"), el("pre", { className: "ig5-code-box ig5-mono" }, branchLines.join("\n")), branches.length > 8 ? el("p", { className: "ig5-card-sub" }, "摘要仅显示前 8 条分支证明；其余见原始结果。") : null) : null,
                routes.length ? el("div", null, el("b", null, "分发器入口路径"), el("pre", { className: "ig5-code-box ig5-mono" }, routeLines.join("\n\n")), routes.length > 8 ? el("p", { className: "ig5-card-sub" }, "摘要仅显示前 8 条分发器路径；其余见原始结果。") : null) : null);
            } else summary = el("p", { className: "ig5-card-sub" }, "未返回去混淆摘要；请查看原始结果中的状态。");
          }
          var irSyncView = null;
          if (level === "ir_sync" && !state.loading && !state.error && state.data && state.data.irSync) {
            var sync = state.data.irSync;
            var amap = sync.addressMap || {};
            var addrs = Object.keys(amap).filter(function (k) { return k !== "_error"; }).slice(0, 80);
            irSyncView = el("div", { className: "ig5-split-ide", style: { marginBottom: 10 }, "aria-label": "四层联动 IR 视图" },
              el("div", { className: "ig5-split-pane" },
                el("div", { className: "ig5-split-header" }, el("span", null, "📄 C 伪代码"), el("span", { className: "ig5-mono ig5-card-sub" }, sync.ea)),
                el("pre", { className: "ig5-code-box ig5-mono", style: { margin: 0, maxHeight: 360 } }, renderHighlightedCode(state.data.code || ""))
              ),
              el("div", { className: "ig5-split-pane" },
                el("div", { className: "ig5-split-header" }, el("span", null, "🔗 ASM ↔ Raw P-code ↔ High P-code"), el("span", { className: "ig5-mono ig5-card-sub" }, addrs.length + " 指令")),
                el("div", { className: "ig5-code-box ig5-mono", style: { margin: 0, maxHeight: 360, fontSize: 11 } },
                  addrs.map(function (eaKey) {
                    var row = amap[eaKey] || {};
                    return el("div", { key: eaKey, style: { padding: "4px 6px", borderBottom: "1px solid rgba(148,163,184,0.12)" } },
                      el("div", { style: { fontWeight: 600 } }, eaKey + "  " + (row.asm || "")),
                      row.rawPcode && row.rawPcode.length ? el("div", { className: "ig5-card-sub" }, "RAW: " + row.rawPcode.slice(0, 3).join(" ; ")) : null,
                      row.highPcode && row.highPcode.length ? el("div", { style: { color: "var(--dsw-alias-brand-primary)" } }, "HIGH: " + row.highPcode.slice(0, 3).join(" ; ")) : null
                    );
                  })
                )
              )
            );
          }
          return el("div", null, el("div", { className: "ig5-form-row" }, el("b", null, "Ghidra p-code · " + level), el("select", { className: "ig5-select", "aria-label": "p-code 层级", value: level, onChange: function (e) { setLevel(e.target.value); } }, el("option", { value: "high" }, "High p-code"), el("option", { value: "raw" }, "Raw p-code"), el("option", { value: "ir_sync" }, "4-Layer IR 联动 (ASM↔Raw↔High↔C)"), el("option", { value: "deobfuscate" }, "去混淆分析 (SSA+SiMBA)"))), el("p", { className: "ig5-card-sub" }, level === "deobfuscate" ? "基于真实 SSA 的有界常量传播、SiMBA 线性 MBA 代数化简、恒定分支和分发器路径分析。只生成分析覆盖层，不修改程序；未知内存、调用和间接跳转保留未决。" : level === "ir_sync" ? "同地址联动展示 ASM、Raw P-code、High P-code 与反编译 C 伪代码。" : "Ghidra IR 保留自身语义，不对应 Reverse 微码成熟度。"), summary, irSyncView, state.loading ? el("p", null, "读取 IR…") : state.error ? el("p", { className: "ig5-error", role: "alert" }, state.error) : el("pre", { className: "ig5-code-box ig5-mono", "aria-label": "IR 原始结果" }, serialized.slice(0, 64000)), serialized.length > 64000 ? el("p", { className: "ig5-card-sub" }, "视图已截断到 64,000 字符；请按范围读取完整工件。") : null);
        }
        function Ig5OverviewCard(props) {
          var approval = workbenchApproval(props.config);
          var session = props.currentSession;
          var sessions = props.sessions || [];
          var isBusy = props.runningCount > 0;
          var isPartial = !!(session && session.partial);
          var dash = props.dash;
          var runningJob = props.runningJob;
          var pingPair = react.useState(""), pingNote = pingPair[0], setPingNote = pingPair[1];
          var snowTopPair = react.useState(function () {
            try { return typeof window.__ig5SnowEnabled === "function" ? window.__ig5SnowEnabled() : true; } catch (e) { return true; }
          }), snowTopOn = snowTopPair[0], setSnowTopOn = snowTopPair[1];
          react.useEffect(function () {
            function onSnowChanged(ev) { setSnowTopOn(Boolean(ev && ev.detail)); }
            try { window.addEventListener("ig5-snow-changed", onSnowChanged); } catch (e) {}
            return function () { try { window.removeEventListener("ig5-snow-changed", onSnowChanged); } catch (e) {} };
          }, []);
          function handleTopSnowToggle() {
            try {
              if (typeof window.__ig5ToggleSnow === "function") setSnowTopOn(window.__ig5ToggleSnow());
              else setSnowTopOn(function (v) { return !v; });
            } catch (e) { setSnowTopOn(function (v) { return !v; }); }
          }

          return el(
            "div",
            { className: "ig5-card ig5-overview-hero" },
            el(
              "div",
              { className: "ig5-card-title" },
              el(
                "div",
                { className: "ig5-card-title-text" },
                el("span", null, "🛠️ 无限五代 · 逆向工作台"),
                el("span", { className: "ig5-chip read ig5-mono" }, (session ? engineName(session.engine) : "IG5") + " · v" + VERSION),
                el(
                  "span",
                  { className: "ig5-chip " + (isBusy || isPartial ? "warn" : "success") },
                  el("span", {
                    className: "ig5-dot " + (isBusy ? "ig5-pulse" : ""),
                    style: { background: isBusy || isPartial ? "var(--dsw-alias-state-warn-primary, #f59e0b)" : "var(--dsw-alias-state-success-primary, #10b981)" }
                  }),
                  isBusy ? "正在分析 (" + (runningJob && runningJob.stage ? runningJob.stage : "执行中") + ")" : isPartial ? "部分分析结果" : session ? "分析会话就绪" : "尚无静态会话"
                )
              ),
              el(
                "div",
                { style: { display: "flex", alignItems: "center", flexWrap: "wrap", gap: 8 } },
                el(
                  "button",
                  {
                    className: "ig5-btn " + (snowTopOn ? "ig5-btn-primary" : ""),
                    style: snowTopOn
                      ? { borderRadius: 999, padding: "4px 12px", borderColor: "rgba(186, 230, 253, 0.45)", background: "rgba(186, 230, 253, 0.16)" }
                      : { borderRadius: 999, padding: "4px 12px", opacity: 0.78 },
                    title: "一键开启或关闭背景飘雪与雾凇冰晶动效（自动记忆偏好）",
                    "aria-pressed": snowTopOn ? "true" : "false",
                    onClick: handleTopSnowToggle
                  },
                  el("span", {
                    className: "ig5-dot",
                    style: { background: snowTopOn ? "#bae6fd" : "#64748b", boxShadow: snowTopOn ? "0 0 8px #bae6fd" : "none" }
                  }),
                  snowTopOn ? "❄ 飘雪特效：开" : "❄ 飘雪特效：关"
                ),
                el(
                  "a",
                  {
                    className: "ig5-project-link",
                    href: PROJECT_URL,
                    target: "_blank",
                    rel: "noopener noreferrer",
                    title: "在 GitHub 查看无限五代项目",
                    "aria-label": "在 GitHub 查看无限五代项目（新标签页打开）"
                  },
                  "GitHub 项目 ↗"
                ),
                sessions.length > 1
                  ? el(
                      "select",
                      {
                        className: "ig5-select ig5-mono",
                        "aria-label": "静态引擎与样本",
                        value: props.selectedIdentity || "",
                        onChange: function (e) { props.onSelectTarget(e.target.value); }
                      },
                      sessions.map(function (s) {
                        return el("option", { key: sessionIdentity(s), value: sessionIdentity(s) }, engineName(s.engine) + " · " + basename(s.target) + " · r" + (s.dbRevision || 0));
                      })
                    )
                  : null,
                el(
                  "button",
                  {
                    className: "ig5-btn",
                    title: "验证所选分析会话的只读函数列表响应",
                    disabled: !session,
                    onClick: function () {
                      readData("funcs", session.target, { limit: 1 }, session.engine || "reverse", session)
                        .then(function () { setPingNote("✓ 已收到 " + engineName(session.engine) + " 的只读函数列表响应"); })
                        .catch(function (err) { setPingNote("✗ 读取异常: " + String(err.message || err)); });
                    }
                  },
                  "验证读取"
                )
              )
            ),
            pingNote ? el("div", { role: "status", className: "ig5-toast-banner " + (pingNote.indexOf("✗") === 0 ? "err" : "ok") }, pingNote) : null,
            runningJob
              ? el(
                  "div",
                  { style: { marginBottom: 12, padding: "8px 10px", background: "var(--dsw-alias-bg-layer-2)", borderRadius: 6 } },
                  el(
                    "div",
                    { style: { display: "flex", justifyContent: "space-between", fontSize: 11, marginBottom: 4 } },
                    el("span", { style: { color: "var(--dsw-alias-brand-primary)" } },
                      "⚡ " + (runningJob.label || "正在自动反编译与扫描") + " · 阶段: " + (runningJob.stage || "analyzing")
                    ),
                    el("span", { className: "ig5-mono" }, (runningJob.pct || 0) + "%")
                  ),
                  el(
                    "div",
                    { className: "ig5-track" },
                    el("div", { className: "ig5-fill", style: { width: Math.max(0, Math.min(100, runningJob.pct || 0)) + "%" } })
                  )
                )
              : null,
            el(
              "div",
              { className: "ig5-stats-grid" },
              el("div", { className: "ig5-stat" },
                el("span", { className: "ig5-stat-label" }, "目标样本 (Target)"),
                el("b", { className: "ig5-stat-value ig5-mono" }, session ? basename(session.target) : "未载入样本"),
                el("span", { className: "ig5-stat-sub" }, session ? (session.size ? session.size + " 字节" : "活跃会话") : "请下达 ig5_open")
              ),
              el("div", { className: "ig5-stat" },
                el("span", { className: "ig5-stat-label" }, "架构位数 (Arch & Bits)"),
                el("b", { className: "ig5-stat-value ig5-mono" }, session && session.bits ? session.bits + "-bit " + (session.file_type || (session.format ? String(session.format).toUpperCase() : (/\.macho$|\.dylib$/i.test(String(session.target || "")) ? "Mach-O" : "PE/ELF"))) : "—"),
                el("span", { className: "ig5-stat-sub" }, session && session.cpu ? session.cpu : "架构未返回")
              ),
              el("div", { className: "ig5-stat" },
                el("span", { className: "ig5-stat-label" }, "函数总量 (Functions)"),
                el("b", { className: "ig5-stat-value ig5-mono" }, session && session.n_funcs ? String(session.n_funcs) : "0"),
                el("span", { className: "ig5-stat-sub" }, session ? engineName(session.engine) + " 分析结果" : "尚无分析结果")
              ),
              el("div", { className: "ig5-stat" },
                el("span", { className: "ig5-stat-label" }, "节段/导入 (Sections/Imp)"),
                el("b", { className: "ig5-stat-value ig5-mono" }, session ? (session.n_segs == null ? "—" : session.n_segs) + " 段 · " + (session.n_imports == null ? "—" : session.n_imports) + " 导入" : "—"),
                el("span", { className: "ig5-stat-sub" }, session && session.projectId ? "工程 " + session.projectId : "工程身份未返回")
              ),
              el("div", { className: "ig5-stat" },
                el("span", { className: "ig5-stat-label" }, "工具调用 (Tool Calls)"),
                el("b", { className: "ig5-stat-value ig5-mono" }, String((dash && dash.calls) || 0) + " 次"),
                el("span", { className: "ig5-stat-sub" }, (dash && dash.errors) ? (dash.errors + " 次拦截/异常") : "0 拦截 · 安全运行")
              ),
              el("div", { className: "ig5-stat" },
                el("span", { className: "ig5-stat-label" }, "工作台审批策略"),
                el("b", { className: "ig5-stat-value ig5-mono" }, approval.label),
                el("span", { className: "ig5-stat-sub", title: approval.detail }, approval.detail)
              )
            )
          );
        }

        /* ── 分段胶囊导航栏 ── */
        function Ig5NavTabs(props) {
          var tabs = [
            { id: "funcs", label: "🧩 函数/双栏/ImHex", tag: props.nFuncs ? String(props.nFuncs) : null },
            { id: "unpack", label: "🔓 智能脱壳与解包", tag: null },
            { id: "strings", label: "🔤 字符串常量", tag: null },
            { id: "listing", label: "📑 节段/符号/结构体", tag: null },
            { id: "scan", label: "🛡 熵光谱与指纹", tag: null },
            { id: "analysis", label: "🔐 解密与协议", tag: null },
            { id: "investigation", label: "🔎 调查状态", tag: null },
            { id: "capture", label: "🌐 流量捕获", tag: null },
            { id: "patches", label: "⚡ 补丁审计与回滚", tag: null },
            { id: "runtime", label: "🐞 动态调试 (x64dbg)", tag: null },
            { id: "tools", label: "🧰 工具能力目录", tag: null },
          ];

          return el(
            "div",
            { className: "ig5-kinds ig5-nav-tabs" },
            tabs.map(function (t) {
              var isSel = props.activeTab === t.id;
              return el(
                "button",
                {
                  key: t.id,
                  className: "ig5-gran-btn" + (isSel ? " ig5-gran-on" : ""),
                  onClick: function () { props.onSelectTab(t.id); }
                },
                el("span", null, t.label),
                t.tag ? el("span", { className: "ig5-kind-n ig5-mono" }, t.tag) : null
              );
            })
          );
        }

        /* ── Tab 1: 函数浏览器 + 反编译 + CFG 拓扑 + 变量切片 ── */
        function Ig5FunctionsView(props) {
          var target = props.target;
          var engine = props.engine || "reverse", scopeKey = engine + "\n" + target;
          var listState = react.useState({ rows: [], total: 0, offset: 0, filter: "", userOnly: false, loading: true, error: null });
          var list = listState[0];
          var setList = listState[1];
          var collapsePair = react.useState(false), listCollapsed = collapsePair[0], setListCollapsed = collapsePair[1];

          var codeState = react.useState({ ea: null, name: null, code: null, loading: false, error: null });
          var storedCode = codeState[0];
          var curCode = storedCode.scope && storedCode.scope !== scopeKey ? { ea: null, loading: false, code: null } : storedCode;
          var setCode = codeState[1];

          var xrefsState = react.useState({ list: [], callers: [], callees: [], loading: false, xrefsError: null, callsError: null });
          var xrefs = xrefsState[0];
          var setXrefs = xrefsState[1];

          var viewModeState = react.useState("code"); // 'code' | 'cfg' | 'slice'
          var viewMode = viewModeState[0];
          var setViewMode = viewModeState[1];

          var cfgState = react.useState(null);
          var cfg = cfgState[0];
          var setCfg = cfgState[1];

          var sliceState = react.useState(null);
          var slice = sliceState[0];
          var setSlice = sliceState[1];
          var focusPair = react.useState({ variable: "", loading: false, lines: [], error: null });
          var focused = focusPair[0], setFocused = focusPair[1];
          var disasmPair = react.useState(null), disasm = disasmPair[0], setDisasm = disasmPair[1];
          var fnActionModePair = react.useState(null), fnActionMode = fnActionModePair[0], setFnActionMode = fnActionModePair[1];
          var fnActionValPair = react.useState(""), fnActionVal = fnActionValPair[0], setFnActionVal = fnActionValPair[1];
          var fnNoticePair = react.useState(null), fnNotice = fnNoticePair[0], setFnNotice = fnNoticePair[1];
          var dossierPair = react.useState(null), dossier = dossierPair[0], setDossier = dossierPair[1];
          var fnBusyPair = react.useState(false), fnBusy = fnBusyPair[0], setFnBusy = fnBusyPair[1];
          var fnDisasmPair = react.useState(null), fnDisasm = fnDisasmPair[0], setFnDisasm = fnDisasmPair[1];
          var fnHexPair = react.useState(null), fnHex = fnHexPair[0], setFnHex = fnHexPair[1];
          var selectionGate = react.useRef(makeRequestGate()), focusGate = react.useRef(makeRequestGate()), disasmGate = react.useRef(makeRequestGate()), modeGate = react.useRef(makeRequestGate());
          var previousTarget = react.useRef(scopeKey);
          if (previousTarget.current !== scopeKey) { previousTarget.current = scopeKey; selectionGate.current.next(); focusGate.current.next(); disasmGate.current.next(); modeGate.current.next(); }
          react.useEffect(function () {
            setCode({ ea: null, name: null, code: null, loading: false, error: null }); setCfg(null); setSlice(null); setDisasm(null); setFnDisasm(null); setFnHex(null);
            setFocused({ variable: "", loading: false, lines: [], error: null }); setXrefs({ list: [], callers: [], callees: [], loading: false, xrefsError: null, callsError: null });
            setFnActionMode(null); setFnActionVal(""); setFnNotice(null); setDossier(null);
            setList(function (s) { return Object.assign({}, s, { rows: [], total: 0, offset: 0 }); });
            setListCollapsed(false);
            return function () { selectionGate.current.next(); focusGate.current.next(); disasmGate.current.next(); modeGate.current.next(); };
          }, [target, engine]);

          react.useEffect(function () {
            if (!target) return;
            var alive = true;
            setList(function (s) { return Object.assign({}, s, { loading: true, error: null, rows: [], total: 0 }); });
            readData("funcs", target, { offset: list.offset || 0, limit: 50, filter: list.filter || "", user_only: list.userOnly ? true : undefined }, engine, props.session)
              .then(function (data) {
                if (!alive) return;
                if (!data || !Array.isArray(data.funcs) || data.funcs.some(function (f) { return !f || typeof f !== "object" || Array.isArray(f); })) throw new Error("函数列表格式无效");
                var total = data.total == null ? data.funcs.length : data.total;
                if (!Number.isSafeInteger(total) || total < data.funcs.length) throw new Error("函数总数无效");
                setList(function (s) { return Object.assign({}, s, { loading: false, rows: data.funcs, total: total, error: null }); });
              })
              .catch(function (e) { if (alive) setList(function (s) { return Object.assign({}, s, { loading: false, rows: [], total: 0, error: String(e.message || e) }); }); });
            return function () { alive = false; };
          }, [target, engine, list.offset, list.searchNonce, list.userOnly]);

          function selectFunction(ea, name) {
            var ticket = selectionGate.current.next(); focusGate.current.next(); disasmGate.current.next(); modeGate.current.next();
            setListCollapsed(true);
            function current() { return selectionGate.current.isCurrent(ticket); }
            setCode({ ea: ea, name: name, code: null, loading: true, error: null, generation: ticket, scope: scopeKey });
            setXrefs({ list: [], callers: [], callees: [], loading: true, xrefsError: null, callsError: null });
            setCfg(null);
            setSlice(null);
            setFnDisasm(null);
            setFnHex(null);
            setDisasm(null); setFocused({ variable: "", loading: false, lines: [], error: null });
            setFnActionMode(null); setFnActionVal(""); setFnNotice(null); setDossier(null);

            // 1. 获取反编译伪代码
            readData("decompile", target, { ea: ea }, engine, props.session)
              .then(function (data) {
                if (!current()) return;
                setCode({ ea: data.ea, name: data.name, addresses: data.addresses || null, code: data.code || data.preview || "(空函数)", loading: false, error: null, generation: ticket, scope: scopeKey });
              })
              .catch(function (e) { if (current()) setCode({ ea: ea, name: name, code: null, loading: false, error: String(e), generation: ticket, scope: scopeKey }); });

            // 2. 交叉引用 & 子调用
            Promise.all([
              readData("xrefs", target, { ea: ea }, engine, props.session).then(function (data) { return { data: data }; }, function (e) { return { error: String(e.message || e) }; }),
              readData("calls", target, { ea: ea }, engine, props.session).then(function (data) { return { data: data }; }, function (e) { return { error: String(e.message || e) }; })
            ]).then(function (results) {
              if (!current()) return;
              var xrefData = (results[0] && results[0].data && results[0].data.rows) || [];
              var callData = (results[1] && results[1].data && results[1].data.rows) || [];
              setXrefs({ list: xrefData, callees: callData, callers: [], loading: false, xrefsError: results[0].error || null, callsError: results[1].error || null });
            });

          }

          // Only request the selected analysis view; every pending read owns its selection generation.
          react.useEffect(function () {
            if (!target || !curCode.ea) return;
            var needType = (viewMode === "cfg" || viewMode === "split_cfg") ? "cfg"
              : viewMode === "slice" ? "slice"
              : viewMode === "split_asm" ? "disasm"
              : viewMode === "hex" ? "bytes" : null;
            if (!needType) return;
            if ((needType === "cfg" && cfg) || (needType === "slice" && slice) || (needType === "disasm" && fnDisasm) || (needType === "bytes" && fnHex)) return;
            var ticket = modeGate.current.next(), ea = curCode.ea;
            var query = needType === "disasm" ? { ea: ea, size: 512, limit: 140 }
              : needType === "bytes" ? { ea: ea, size: 256 }
              : { ea: ea };
            readData(needType, target, query, engine, props.session).then(function (data) {
              if (!modeGate.current.isCurrent(ticket)) return;
              if (needType === "cfg") setCfg(data);
              else if (needType === "slice") setSlice(data);
              else if (needType === "disasm") setFnDisasm(data);
              else if (needType === "bytes") setFnHex(data);
            }).catch(function (e) {
              if (!modeGate.current.isCurrent(ticket)) return;
              var errText = String(e.message || e);
              if (needType === "cfg") setCfg({ error: errText, blocks: [], edges: [] });
              else if (needType === "slice") setSlice({ error: errText, variables: [] });
              else if (needType === "disasm") setFnDisasm({ error: errText, rows: [] });
              else if (needType === "bytes") setFnHex({ error: errText, hex: "" });
            });
            return function () { modeGate.current.next(); };
          }, [target, engine, curCode.ea, curCode.generation, viewMode]);

          function chooseFunction(ea, name) {
            if (typeof props.onNavigate === "function") props.onNavigate({ ea: ea, name: name });
            else selectFunction(ea, name);
          }
          react.useEffect(function () {
            if (props.focus && props.focus.engine === engine && normalizedTarget(props.focus.target) === normalizedTarget(target)) selectFunction(props.focus.ea, props.focus.name);
          }, [props.focus && props.focus.token, target, engine]);

          function focusVariable(variable) {
            var ticket = focusGate.current.next();
            setFocused({ variable: variable, loading: true, lines: [], error: null });
            readData("slice", target, { ea: curCode.ea, var: variable }, engine, props.session).then(function (data) {
              if (focusGate.current.isCurrent(ticket)) setFocused({ variable: variable, loading: false, lines: data.slice_lines || [], error: null });
            }).catch(function (e) { if (focusGate.current.isCurrent(ticket)) setFocused({ variable: variable, loading: false, lines: [], error: String(e.message || e) }); });
          }

          function openBlock(block) {
            var ticket = disasmGate.current.next();
            setDisasm({ ea: block.start, block: block.id, rows: [], loading: true });
            var size = 256;
            try { var span = BigInt(block.end) - BigInt(block.start); if (span > 0n) size = Number(span > 8192n ? 8192n : span); } catch (e) {}
            readData("disasm", target, { ea: block.start, size: size, limit: 120 }, engine, props.session).then(function (data) {
              if (disasmGate.current.isCurrent(ticket)) setDisasm({ ea: block.start, block: block.id, rows: data.rows || [], loading: false, nextEa: data.nextEa });
            }).catch(function (e) { if (disasmGate.current.isCurrent(ticket)) setDisasm({ ea: block.start, block: block.id, rows: [], loading: false, error: String(e.message || e) }); });
          }

          if (!target) {
            return el("div", { className: "ig5-card", style: { textAlign: "center", padding: "40px 20px" } },
              el("p", { style: { color: "var(--dsw-alias-label-secondary)" } },
                "当前未载入逆向样本。请在会话中让模型使用「ig5_open」打开目标二进制文件。"
              )
            );
          }

          var page = Math.floor((list.offset || 0) / 50) + 1;
          var pages = Math.max(1, Math.ceil((list.total || 0) / 50));

          return el(
            "div",
            { className: "ig5-cols ig5-function-workspace", style: { alignItems: "flex-start" } },
            curCode.ea ? el("button", { className: "ig5-btn ig5-mobile-only", "aria-expanded": !listCollapsed, onClick: function () { setListCollapsed(!listCollapsed); } }, listCollapsed ? "返回函数列表" : "收起函数列表") : null,
            // 左列卡片：函数检索与分页列表
            el(
              "div",
              { className: "ig5-card ig5-col ig5-functions-list" + (curCode.ea && listCollapsed ? " is-collapsed" : "") },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "函数浏览 (Functions)"),
                el("span", { className: "ig5-chip ig5-mono " + (list.error ? "warn" : "read") },
                  list.error ? "读取失败" : list.loading ? "读取中…" : list.total + " 项")
              ),
              el(
                "div",
                { style: { display: "flex", gap: 6, marginBottom: 8, alignItems: "center" } },
                el("input", {
                  className: "ig5-input ig5-mono",
                  style: { flex: 1 },
                  placeholder: "过滤函数名并按回车...",
                  value: list.filter,
                  onChange: function (e) { setList(function (s) { return Object.assign({}, s, { filter: e.target.value }); }); },
                  onKeyDown: function (e) {
                    if (e.key === "Enter") setList(function (s) { return Object.assign({}, s, { offset: 0, searchNonce: (s.searchNonce || 0) + 1 }); });
                  }
                }),
                el("button", {
                  className: "ig5-btn" + (list.userOnly ? " ig5-btn-primary" : ""),
                  style: { fontSize: 11, padding: "4px 8px" },
                  title: "根据当前静态引擎提供的库函数标记过滤列表",
                  onClick: function () { setList(function (s) { return Object.assign({}, s, { userOnly: !s.userOnly, offset: 0 }); }); }
                }, list.userOnly ? "仅用户代码" : "全部函数")
              ),
              list.error ? el("div", { role: "alert", className: "ig5-error" },
                el("p", null, "函数列表读取失败 · " + list.error),
                el("button", { className: "ig5-btn", onClick: function () {
                  if (typeof props.onRefreshFeed === "function") props.onRefreshFeed();
                  setList(function (s) { return Object.assign({}, s, { searchNonce: (s.searchNonce || 0) + 1 }); });
                } }, "刷新并重试")
              ) : list.loading ? null : el(
                "div",
                { className: "ig5-table-wrap" },
                el(
                  "table",
                  { className: "ig5-table ig5-mono" },
                  el("thead", null,
                    el("tr", null,
                      el("th", { style: { width: 95 } }, "地址 (EA)"),
                      el("th", null, "函数名"),
                      el("th", { style: { width: 50, textAlign: "right" } }, "大小")
                    )
                  ),
                  el("tbody", null,
                    list.rows.map(function (f) {
                      var isSel = curCode.ea === f.ea;
                      return el(
                        "tr",
                        {
                          key: f.ea,
                          className: isSel ? "selected" : "",
                          onClick: function () { chooseFunction(f.ea, f.name); }
                        },
                        el("td", { style: { color: "var(--dsw-alias-brand-primary)" } }, f.ea),
                        el("td", { style: { fontWeight: 500 } },
                          f.name,
                          f.is_lib ? el("span", { className: "ig5-chip", style: { fontSize: 10, padding: "1px 4px", marginLeft: 6, opacity: 0.7 } }, "LIB") : null
                        ),
                        el("td", { style: { textAlign: "right", color: "var(--dsw-alias-label-secondary)" } }, f.size != null ? String(f.size) : "—")
                      );
                    })
                  )
                )
              ),
              !list.error && !list.loading && el(
                "div",
                { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 10 } },
                el("span", { className: "ig5-card-sub ig5-mono" }, "第 " + page + " / " + pages + " 页"),
                el("div", { style: { display: "flex", gap: 6 } },
                  el("button", {
                    className: "ig5-btn",
                    disabled: (list.offset || 0) <= 0,
                    onClick: function () { setList(function (s) { return Object.assign({}, s, { offset: Math.max(0, s.offset - 50) }); }); }
                  }, "上一页"),
                  el("button", {
                    className: "ig5-btn",
                    disabled: list.offset + 50 >= list.total,
                    onClick: function () { setList(function (s) { return Object.assign({}, s, { offset: s.offset + 50 }); }); }
                  }, "下一页")
                )
              )
            ),
            // 右列卡片：Reverse 伪代码 / CFG 控制流拓扑 / 变量与微代码切片 三模切换
            el(
              "div",
              { className: "ig5-card ig5-col ig5-functions-detail" },
              el(
                "div",
                { className: "ig5-card-title" },
                el(
                  "div",
                  { className: "ig5-card-title-text" },
                  el("span", null, curCode.ea ? (curCode.name || "func") : "反编译与拓扑分析"),
                  curCode.ea ? el("span", { className: "ig5-chip read ig5-mono" }, curCode.ea) : null,
                  curCode.addresses && curCode.addresses.status === "mapped" && curCode.addresses.space === "elf_vaddr"
                    ? el("span", { className: "ig5-chip read ig5-mono" }, "ELF vaddr " + curCode.addresses.value) : null
                ),
                el(
                  "div",
                  { style: { display: "flex", gap: 6 } },
                  el(
                    "div",
                    { className: "ig5-kinds" },
                    [
                      { id: "code", label: "伪代码 (C)" },
                      { id: "split_asm", label: "⚡ 双栏 (C+ASM)" },
                      { id: "split_cfg", label: "⚡ 双栏 (C+CFG)" },
                      { id: "cfg", label: "控制流 (CFG)" },
                      { id: "hex", label: "🔢 十六进制 (ImHex)" },
                      { id: "slice", label: "变量与切片" },
                      { id: "ir", label: "Ghidra p-code" },
                    ].filter(function (m) { return m.id !== "ir" || engine === "ghidra" || props.session && props.session.provider === "ghidra"; }).map(function (m) {
                      return el("button", {
                        key: m.id,
                        className: "ig5-gran-btn" + (viewMode === m.id ? " ig5-gran-on" : ""),
                          "aria-pressed": viewMode === m.id,
                        onClick: function () { setViewMode(m.id); }
                      }, m.label);
                    })
                  ),
                  curCode.code && viewMode === "code"
                    ? el("button", {
                        className: "ig5-btn",
                        onClick: function () {
                          if (curCode.code && navigator.clipboard) {
                            navigator.clipboard.writeText(curCode.code);
                            setFnNotice({ kind: "ok", text: "✓ 已将伪代码复制到剪贴板" });
                          }
                        }
                      }, "复制代码")
                    : null
                )
              ),
              curCode.ea ? el("div", { className: "ig5-form-row", style: { marginTop: -4, marginBottom: 8 } },
                el("button", {
                  className: "ig5-btn",
                  disabled: fnBusy,
                  onClick: function () {
                    setFnActionMode(fnActionMode === "rename" ? null : "rename");
                    setFnActionVal(curCode.name || "");
                  }
                }, "✏️ 重命名函数"),
                el("button", {
                  className: "ig5-btn",
                  disabled: fnBusy,
                  onClick: function () {
                    setFnActionMode(fnActionMode === "comment" ? null : "comment");
                    setFnActionVal("");
                  }
                }, "💬 写入注释"),
                el("button", {
                  className: "ig5-btn",
                  disabled: fnBusy,
                  onClick: function () {
                    setFnBusy(true);
                    setFnNotice({ kind: "busy", text: "📦 正在提取深度档案 (Dossier: 栈帧 / 调用链 / 边界地址)…" });
                    runWorkbenchAction("ig5_decompile", { target: target, engine: engine, ea: curCode.ea, style: "dossier" })
                      .then(function (res) {
                        setFnBusy(false);
                        setDossier(res);
                        setFnNotice({ kind: "ok", text: "✓ 深度档案 (Dossier) 已生成" });
                      })
                      .catch(function (err) {
                        setFnBusy(false);
                        setFnNotice({ kind: "err", text: "提取失败: " + String(err.message || err) });
                      });
                  }
                }, "📦 深度档案 (Dossier)")
              ) : null,
              curCode.ea && fnActionMode ? el("div", { className: "ig5-form-row" },
                el("input", {
                  className: "ig5-input ig5-mono",
                  style: { flex: 1 },
                  "aria-label": fnActionMode === "rename" ? "新函数名输入" : "函数注释输入",
                  placeholder: fnActionMode === "rename" ? "输入新函数标识符 (如 decrypt_config)…" : "输入写入数据库的逆向分析注释…",
                  value: fnActionVal,
                  onChange: function (e) { setFnActionVal(e.target.value); }
                }),
                el("button", {
                  className: "ig5-btn ig5-btn-primary",
                  disabled: fnBusy || !fnActionVal.trim(),
                  onClick: function () {
                    var mode = fnActionMode, val = fnActionVal.trim();
                    setFnBusy(true);
                    var tool = mode === "rename" ? "ig5_rename" : "ig5_comment";
                    var args = mode === "rename"
                      ? { target: target, engine: engine, ea: curCode.ea, new_name: val }
                      : { target: target, engine: engine, ea: curCode.ea, text: val };
                    runWorkbenchAction(tool, args)
                      .then(function () {
                        setFnBusy(false);
                        setFnActionMode(null);
                        setFnNotice({ kind: "ok", text: mode === "rename" ? ("✓ 已重命名为 " + val) : "✓ 注释已写入数据库" });
                        if (mode === "rename") setCode(function (c) { return Object.assign({}, c, { name: val }); });
                        setList(function (s) { return Object.assign({}, s, { searchNonce: (s.searchNonce || 0) + 1 }); });
                        if (typeof props.onRefreshFeed === "function") props.onRefreshFeed();
                      })
                      .catch(function (err) {
                        setFnBusy(false);
                        setFnNotice({ kind: "err", text: "操作失败: " + String(err.message || err) });
                      });
                  }
                }, fnBusy ? "写入中…" : "确认写入"),
                el("button", { className: "ig5-btn", onClick: function () { setFnActionMode(null); } }, "取消")
              ) : null,
              fnNotice ? el("div", { role: "status", className: "ig5-toast-banner " + (fnNotice.kind === "err" ? "err" : fnNotice.kind === "ok" ? "ok" : "") }, fnNotice.text) : null,
              dossier ? el("details", { style: { marginBottom: 10 }, open: true },
                el("summary", { className: "ig5-card-sub" }, "📦 深度函数档案 (Dossier JSON · 含调用点 RVA 与栈布局)"),
                el("pre", { className: "ig5-code-box ig5-mono", style: { maxHeight: 240 } }, JSON.stringify(dossier, null, 2).slice(0, 32000))
              ) : null,
              curCode.ea
                ? el(
                    "div",
                    null,
                    viewMode === "ir" && el(Ig5IrView, { key: engine + ":" + curCode.ea, target: target, engine: engine, session: props.session, ea: curCode.ea }),
                    // 视图 1: 伪代码（带无损 C 实时语法着色）
                    viewMode === "code" && (
                      curCode.loading
                        ? el("div", { style: { padding: 30, color: "var(--dsw-alias-label-secondary)", textAlign: "center" } }, "正在使用 " + engineName(engine) + " 反编译该函数...")
                        : curCode.error
                        ? el("div", { style: { padding: 20, color: "var(--dsw-alias-state-error-primary)" } }, "反编译失败: " + curCode.error)
                        : el("pre", { className: "ig5-code-box ig5-mono" }, renderHighlightedCode(curCode.code))
                    ),
                    // 视图 1b: 双栏联动 IDE (C 伪代码 + 语法着色反汇编)
                    viewMode === "split_asm" && el("div", { className: "ig5-split-ide", "aria-label": "双栏联动伪代码与反汇编" },
                      el("div", { className: "ig5-split-pane" },
                        el("div", { className: "ig5-split-header" }, el("span", null, "📄 C 伪代码 (" + engineName(engine) + ")"), el("span", { className: "ig5-mono ig5-card-sub" }, curCode.ea)),
                        curCode.loading ? el("div", { style: { padding: 20 } }, "正在反编译…")
                          : curCode.error ? el("div", { className: "ig5-error", style: { padding: 14 } }, curCode.error)
                          : el("pre", { className: "ig5-code-box ig5-mono", style: { margin: 0, borderRadius: 0, border: "none", maxHeight: 520 } }, renderHighlightedCode(curCode.code))
                      ),
                      el("div", { className: "ig5-split-pane" },
                        el("div", { className: "ig5-split-header" }, el("span", null, "⚙️ 指令级反汇编 (操作数地址点击即跳)"), el("span", { className: "ig5-mono ig5-card-sub" }, fnDisasm && fnDisasm.rows ? fnDisasm.rows.length + " insns" : "加载中")),
                        !fnDisasm ? el("div", { style: { padding: 20 }, className: "ig5-card-sub" }, "正在解码指令流…")
                          : fnDisasm.error ? el("div", { className: "ig5-error", style: { padding: 14 } }, fnDisasm.error)
                          : renderColoredAsmRows(fnDisasm.rows || [], function (targetAddr) { chooseFunction(targetAddr, ""); })
                      )
                    ),
                    // 视图 1c: 双栏图谱 IDE (C 伪代码 + 交互式 SVG 控制流图)
                    viewMode === "split_cfg" && el("div", { className: "ig5-split-ide", "aria-label": "双栏联动伪代码与控制流图" },
                      el("div", { className: "ig5-split-pane" },
                        el("div", { className: "ig5-split-header" }, el("span", null, "📄 C 伪代码 (" + engineName(engine) + ")"), el("span", { className: "ig5-mono ig5-card-sub" }, curCode.ea)),
                        curCode.loading ? el("div", { style: { padding: 20 } }, "正在反编译…")
                          : curCode.error ? el("div", { className: "ig5-error", style: { padding: 14 } }, curCode.error)
                          : el("pre", { className: "ig5-code-box ig5-mono", style: { margin: 0, borderRadius: 0, border: "none", maxHeight: 520 } }, renderHighlightedCode(curCode.code))
                      ),
                      el("div", { className: "ig5-split-pane" },
                        el("div", { className: "ig5-split-header" }, el("span", null, "🕸️ SVG 控制流拓扑 (双击节点看汇编)"), el("span", { className: "ig5-mono ig5-card-sub" }, cfg ? (cfg.total_blocks || 0) + " 块" : "加载中")),
                        !cfg ? el("div", { style: { padding: 20 }, className: "ig5-card-sub" }, "正在构建 CFG 拓扑…")
                          : cfg.error ? el("div", { className: "ig5-error", style: { padding: 14 } }, cfg.error)
                          : el("div", { style: { padding: 6 } }, el(CfgGraph, { cfg: cfg, onOpen: openBlock }))
                      )
                    ),
                    // 视图 1d: ImHex 风格 16 列十六进制与 ASCII 检视器 + .hexpat 结构模板叠加
                    viewMode === "hex" && (
                      !fnHex ? el("div", { style: { padding: 24 }, className: "ig5-card-sub" }, "正在读取函数入口 256 字节原始镜像…")
                        : fnHex.error ? el("div", { className: "ig5-error" }, fnHex.error)
                        : el("div", null,
                            renderImHexInspector(fnHex.hex || fnHex.bytes || fnHex.rawOutput || "", curCode.ea),
                            el(Ig5HexPatternOverlay, { hex: fnHex.hex || fnHex.bytes || "" })
                          )
                    ),
                    // 视图 2: 控制流图 (CFG) 拓扑与 Mermaid
                    viewMode === "cfg" && (
                      cfg
                        ? el(
                            "div",
                            null,
                            el("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 8 } },
                              el("span", { className: "ig5-card-sub ig5-mono" },
                              "共 " + (cfg.total_blocks || 0) + " 个基本块 · " + (cfg.total_edges || 0) + " 条跳转边"
                              ),
                              el("button", {
                                className: "ig5-btn",
                                onClick: function () {
                                  if (cfg.mermaid && navigator.clipboard) {
                                    navigator.clipboard.writeText(cfg.mermaid);
                                    setFnNotice({ kind: "ok", text: "✓ 已复制 Mermaid 流程图源码到剪贴板" });
                                  }
                                }
                              }, "复制 Mermaid 图表")
                            ),
                            cfg.error ? el("div", { className: "ig5-error", role: "alert" }, cfg.error) : el(CfgGraph, { cfg: cfg, onOpen: openBlock }),
                            disasm ? el("div", { style: { marginTop: 12 } },
                              el("div", { className: "ig5-form-row" }, el("b", { className: "ig5-mono" }, "B" + disasm.block + " · " + disasm.ea + " 反汇编（只读）"), el("button", { className: "ig5-btn", onClick: function () { disasmGate.current.next(); setDisasm(null); } }, "关闭")),
                              disasm.loading ? el("p", { className: "ig5-card-sub", role: "status" }, "正在读取基本块指令…") : disasm.error ? el("p", { className: "ig5-error", role: "alert" }, disasm.error) : el("pre", { className: "ig5-code-box ig5-mono" }, disasm.rows.map(function (row, i) { return el("span", { key: i, className: "ig5-code-line" }, row.ea + "  " + (row.bytes || "").padEnd(24) + "  " + row.text); }))) : null,
                            el("details", { style: { marginTop: 10 } }, el("summary", { className: "ig5-card-sub" }, "Mermaid 源码"), el("pre", { className: "ig5-code-box ig5-mono" }, cfg.mermaid)),
                            el("div", { style: { marginTop: 10 } },
                              el("div", { style: { fontSize: 11, fontWeight: 600, color: "var(--dsw-alias-label-secondary)", marginBottom: 4 } }, "基本块明细:"),
                              el(
                                "div",
                                { style: { display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(170px, 1fr))", gap: 6, maxHeight: 150, overflowY: "auto" } },
                                (cfg.blocks || []).map(function (b) {
                                  return el("button", { key: b.id, className: "ig5-btn", onClick: function () { openBlock(b); }, style: { background: "var(--dsw-alias-bg-layer-2)", padding: "4px 8px", borderRadius: 4, fontSize: 11, textAlign: "left" } },
                                    el("div", { className: "ig5-mono", style: { fontWeight: 600, color: "var(--dsw-alias-brand-primary)" } }, "B" + b.id + " [" + b.start + "]"),
                                    el("div", { className: "ig5-card-sub" }, b.insns + " 条指令 · 跳转 -> " + ((b.succs || []).join(", ") || "返回"))
                                  );
                                })
                              )
                            )
                          )
                        : el("div", { style: { padding: 30, color: "var(--dsw-alias-label-secondary)", textAlign: "center" } }, "正在提取控制流图基本块...")
                    ),
                    // 视图 3: 变量表与微代码切片
                    viewMode === "slice" && (
                      slice
                        ? el(
                            "div",
                            null,
                            el("div", { style: { fontSize: 12, fontWeight: 600, color: "var(--dsw-alias-label-secondary)", marginBottom: 8 } },
                              "局部变量与参数清单 (" + (slice.variables || []).length + " 个) · 点击变量查看匹配代码行"
                            ),
                            el(
                              "div",
                              { className: "ig5-table-wrap", style: { maxHeight: 220, marginBottom: 12 } },
                              el(
                                "table",
                                { className: "ig5-table ig5-mono" },
                                el("thead", null,
                                  el("tr", null,
                                    el("th", null, "变量名"),
                                    el("th", null, "推导类型"),
                                    el("th", null, "宽度 (字节)"),
                                    el("th", null, "角色")
                                  )
                                ),
                                el("tbody", null,
                                  (slice.variables || []).map(function (v, idx) {
                                    return el("tr", { key: idx, className: focused.variable === v.name ? "selected" : "", onClick: function () { focusVariable(v.name); }, tabIndex: 0, onKeyDown: function (e) { if (e.key === "Enter") focusVariable(v.name); } },
                                      el("td", { style: { fontWeight: 600, color: "var(--dsw-alias-brand-primary)" } }, v.name),
                                      el("td", null, v.type),
                                      el("td", null, v.size != null ? String(v.size) : "—"),
                                      el("td", null, v.is_arg === true ? el("span", { className: "ig5-chip read" }, "参数") : v.is_arg === false ? "局部变量" : "角色未提供")
                                    );
                                  })
                                )
                              )
                            ),
                            slice.error ? el("div", { className: "ig5-error", role: "alert" }, slice.error) : null,
                            focused.variable ? el("div", null,
                              el("div", { className: "ig5-form-row" }, el("b", { className: "ig5-mono" }, "关注变量 · " + focused.variable), el("span", { className: "ig5-card-sub" }, "按标识符匹配代码行，非完整数据流证明")),
                              focused.loading ? el("p", { role: "status", className: "ig5-card-sub" }, "正在提取变量切片…") : focused.error ? el("p", { className: "ig5-error", role: "alert" }, focused.error) : focused.lines.length ? el("pre", { className: "ig5-code-box ig5-mono" }, renderCodeLines(focused.lines, focused.variable)) : el("p", { className: "ig5-card-sub" }, "没有匹配代码行。")) : el("p", { className: "ig5-card-sub" }, "选择变量后读取 focused slice 并高亮匹配位置。")
                          )
                        : el("div", { style: { padding: 30, color: "var(--dsw-alias-label-secondary)", textAlign: "center" } }, "正在提取局部变量与 AST 节点...")
                    ),
                    // 关联交叉引用与子调用抽屉
                    el(
                      "div",
                      { style: { marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--dsw-alias-border-l1)" } },
                      el("div", { style: { fontSize: 12, fontWeight: 600, color: "var(--dsw-alias-label-secondary)", marginBottom: 6 } },
                        xrefs.loading ? "正在读取关联调用链…" : "关联调用链: " + (xrefs.callsError ? "子调用读取失败" : xrefs.callees.length + " 个子调用") + " · " + (xrefs.xrefsError ? "交叉引用读取失败" : xrefs.list.length + " 个交叉引用")
                      ),
                      xrefs.xrefsError ? el("p", { className: "ig5-error", role: "alert" }, "交叉引用读取失败: " + xrefs.xrefsError) : null,
                      xrefs.callsError ? el("p", { className: "ig5-error", role: "alert" }, "子调用读取失败: " + xrefs.callsError) : null,
                      el(
                        "div",
                        { style: { display: "flex", flexWrap: "wrap", gap: 6 } },
                        xrefs.callees.map(function (c, idx) {
                          return el("span", {
                            key: "c" + idx,
                            className: "ig5-chip read",
                            style: { cursor: "pointer" },
                            onClick: function () { chooseFunction(c.ea || "", c.name || ""); }
                          }, "调用 -> " + (c.name || c.ea));
                        }),
                        xrefs.list.map(function (x, idx) {
                          return el("span", {
                            key: "x" + idx,
                            className: "ig5-chip write",
                            style: { cursor: "pointer" },
                            onClick: function () { chooseFunction(x.func_ea || x.from || x.ea, x.func_name || ""); }
                          }, "引用自 <- " + (x.func_name || x.from || x.ea));
                        }),
                        (!xrefs.loading && !xrefs.xrefsError && !xrefs.callsError && !xrefs.callees.length && !xrefs.list.length) ? el("span", { className: "ig5-card-sub" }, "无外部交叉调用记录") : null
                      )
                    )
                  )
                : el("div", { style: { padding: 50, textAlign: "center", color: "var(--dsw-alias-label-secondary)" } },
                    "选择函数，查看当前静态引擎的伪代码、CFG 拓扑及变量焦点行。"
                  )
            )
          );
        }

        /* ── Tab 2: 字符串常量库 (Strings) ── */
        function Ig5StringsView(props) {
          var target = props.target;
          var engine = props.engine || "reverse";
          var statePair = react.useState({ rows: [], offset: 0, total: 0, filter: "", loading: false, error: null });
          var data = statePair[0];
          var setData = statePair[1];
          var refsPair = react.useState(null), refs = refsPair[0], setRefs = refsPair[1];
          var refsGate = react.useRef(makeRequestGate()), refsScope = react.useRef(engine + "\n" + target);
          if (refsScope.current !== engine + "\n" + target) { refsScope.current = engine + "\n" + target; refsGate.current.next(); }
          react.useEffect(function () { setRefs(null); setData(function (s) { return Object.assign({}, s, { rows: [], total: 0, offset: 0 }); }); return function () { refsGate.current.next(); }; }, [target, engine]);

          react.useEffect(function () {
            if (!target) return;
            var alive = true;
            setData(function (s) { return Object.assign({}, s, { loading: true, error: null }); });
            readData("strings", target, { offset: data.offset || 0, limit: 80 }, engine, props.session)
              .then(function (result) {
                if (!alive) return;
                var list = result.strings || [];
                setData(function (s) { return Object.assign({}, s, { loading: false, rows: list, total: result.total || list.length }); });
              })
              .catch(function (e) { if (alive) setData(function (s) { return Object.assign({}, s, { loading: false, error: String(e.message || e) }); }); });
            return function () { alive = false; };
          }, [target, engine, data.offset]);
          function showReferences(ea) {
            var ticket = refsGate.current.next(); setRefs({ ea: ea, loading: true, rows: [] });
            readData("xrefs", target, { ea: ea }, engine, props.session).then(function (result) { if (refsGate.current.isCurrent(ticket)) setRefs({ ea: ea, loading: false, rows: result.rows || [] }); }).catch(function (e) { if (refsGate.current.isCurrent(ticket)) setRefs({ ea: ea, loading: false, rows: [], error: String(e.message || e) }); });
          }

          var filtered = (data.rows || []).filter(function (item) {
            if (!data.filter) return true;
            return String(item.str || "").toLowerCase().indexOf(data.filter.toLowerCase()) !== -1 ||
                   String(item.ea || "").indexOf(data.filter) !== -1;
          });

          return el(
            "div",
            { className: "ig5-card" },
            data.error ? el("p", { className: "ig5-error", role: "alert" }, data.error) : null,
            refs ? el("div", { className: "ig5-card", style: { marginBottom: 10 } }, el("b", { className: "ig5-mono" }, engineName(engine) + " · " + refs.ea + " 引用"), refs.loading ? el("p", null, "读取引用…") : refs.error ? el("p", { className: "ig5-error" }, refs.error) : refs.rows.length ? refs.rows.map(function (item, index) { return el("button", { key: index, className: "ig5-btn ig5-mono", disabled: typeof props.onNavigate !== "function", onClick: function () { props.onNavigate({ ea: item.func_ea || item.from || item.ea, name: item.func_name || item.name || "" }); } }, (item.func_name || item.name || "引用位置") + " · " + (item.func_ea || item.from || item.ea)); }) : el("p", { className: "ig5-card-sub" }, "没有引用记录。")) : null,
            el(
              "div",
              { className: "ig5-card-title" },
              el("span", { className: "ig5-card-title-text" }, "🔤 字符串常量库 (String Literals)"),
              el("span", { className: "ig5-chip read ig5-mono" }, "匹配 " + filtered.length + " / " + data.rows.length + " 项")
            ),
            el(
              "div",
              { style: { display: "flex", gap: 8, marginBottom: 10 } },
              el("input", {
                className: "ig5-input ig5-mono",
                style: { flex: 1 },
                placeholder: "实时过滤字符串关键字 (如 password, key, http, flag, error)...",
                value: data.filter,
                onChange: function (e) { setData(Object.assign({}, data, { filter: e.target.value })); }
              })
            ),
            el(
              "div",
              { className: "ig5-table-wrap" },
              el(
                "table",
                { className: "ig5-table ig5-mono" },
                el("thead", null,
                  el("tr", null,
                    el("th", { style: { width: 110 } }, "地址 (EA)"),
                    el("th", { style: { width: 60 } }, "长度"),
                    el("th", null, "字符串内容 (Literal)"),
                    el("th", { style: { width: 90, textAlign: "right" } }, "操作")
                  )
                ),
                el("tbody", null,
                  filtered.map(function (row, idx) {
                    return el("tr", { key: idx },
                      el("td", { style: { color: "var(--dsw-alias-brand-primary)" } }, row.ea),
                      el("td", { style: { color: "var(--dsw-alias-label-secondary)" } }, String(row.length || (row.str || "").length)),
                      el("td", { style: { color: "var(--dsw-alias-label-primary)", wordBreak: "break-all" } }, String(row.str)),
                      el("td", { style: { textAlign: "right" } },
                        el("button", {
                          className: "ig5-btn",
                          style: { fontSize: 11, padding: "2px 8px" },
                          onClick: function () {
                            showReferences(row.ea);
                          }
                        }, "查引用")
                      )
                    );
                  })
                )
              )
            )
          );
        }

        /* ── Tab 3: 节段、符号与结构体库 (Listing & Structs) ── */
        function Ig5ListingView(props) {
          var target = props.target;
          var engine = props.engine || "reverse", scopeKey = engine + "\n" + target;
          var subTabPair = react.useState("segments");
          var subTab = subTabPair[0];
          var setSubTab = subTabPair[1];

          var dataPair = react.useState({ list: [], structs: [], loading: false, error: null });
          var data = dataPair[0];
          var setData = dataPair[1];
          var typePair = react.useState({ name: "", declaration: "", revision: 0, fields: [], error: null });
          var selectedType = typePair[0], setSelectedType = typePair[1];
          var typeGate = react.useRef(makeRequestGate());
          var typeTarget = react.useRef(scopeKey);
          if (typeTarget.current !== scopeKey) { typeTarget.current = scopeKey; typeGate.current.next(); }
          var refreshPair = react.useState(0), refresh = refreshPair[0], setRefresh = refreshPair[1];
          react.useEffect(function () { typeGate.current.next(); setSelectedType({ name: "", declaration: "", revision: 0, fields: [], error: null }); return function () { typeGate.current.next(); }; }, [target, engine]);
          function loadType(name) {
            var ticket = typeGate.current.next();
            readData("struct", target, { action: "get", name: name }, engine, props.session).then(function (result) {
              if (!typeGate.current.isCurrent(ticket)) return;
              setSelectedType(function (s) { return { name: name, declaration: result.decl || "", fields: result.fields || [], revision: s.revision + 1, error: result.decl ? null : "引擎未返回可编辑 C 声明；请根据字段列表填写完整声明后再生成草稿。" }; });
            }).catch(function (e) { if (typeGate.current.isCurrent(ticket)) setSelectedType(function (s) { return Object.assign({}, s, { error: String(e.message || e) }); }); });
          }

          react.useEffect(function () {
            if (!target) return;
            var alive = true;
            setData(function (s) { return Object.assign({}, s, { loading: true, error: null }); });
            if (subTab === "structs") {
              readData("struct", target, { action: "list", limit: 100 }, engine, props.session)
                .then(function (result) {
                  if (!alive) return;
                  setData({ list: [], structs: result.items || [], loading: false });
                })
                .catch(function (e) { if (alive) setData({ list: [], structs: [], loading: false, error: String(e.message || e) }); });
            } else {
              readData("listing", target, { kind: subTab, limit: 150 }, engine, props.session)
                .then(function (result) {
                  if (!alive) return;
                  setData({ list: result.rows || [], structs: [], loading: false });
                })
                .catch(function (e) { if (alive) setData({ list: [], structs: [], loading: false, error: String(e.message || e) }); });
            }
            return function () { alive = false; };
          }, [target, engine, subTab, refresh]);

          return el(
            "div",
            { className: "ig5-card" },
            el(
              "div",
              { className: "ig5-card-title" },
              el("span", { className: "ig5-card-title-text" }, "📑 节段、符号与结构体库 (Listing & Structs)"),
              el(
                "div",
                { className: "ig5-kinds" },
                [
                  { id: "segments", label: "节段结构 (Segments)" },
                  { id: "imports", label: "导入函数 (Imports)" },
                  { id: "exports", label: "导出符号 (Exports)" },
                  { id: "structs", label: "结构体与类型 (Structs)" },
                ].map(function (k) {
                  return el("button", {
                    key: k.id,
                    className: "ig5-gran-btn" + (subTab === k.id ? " ig5-gran-on" : ""),
                    "aria-pressed": subTab === k.id,
                    onClick: function () { setSubTab(k.id); }
                  }, k.label);
                })
              )
            ),
            data.error ? el("p", { className: "ig5-error", role: "alert" }, data.error) : null,
            subTab === "structs" ? el("div", null,
              el("div", { className: "ig5-form-row" },
                el("button", { className: "ig5-btn", onClick: function () { typeGate.current.next(); setSelectedType(function (s) { return { name: "", declaration: "", fields: [], revision: s.revision + 1, error: null }; }); } }, "新增声明"),
                el("button", { className: "ig5-btn", onClick: function () { setRefresh(function (v) { return v + 1; }); } }, "刷新类型列表")),
              el(StructEditor, { target: target, engine: engine, inputActions: props.inputActions, name: selectedType.name, declaration: selectedType.declaration, revision: selectedType.revision }),
              selectedType.error ? el("div", { className: "ig5-error", role: "alert" }, selectedType.error) : null,
              selectedType.name ? el("div", { style: { margin: "8px 0" } }, el("b", { className: "ig5-mono" }, selectedType.name + " 字段布局"), el("pre", { className: "ig5-code-box ig5-mono", style: { maxHeight: 180 } }, selectedType.fields.map(function (f) { return "+" + f.offset + "B [" + f.size + "B] " + f.type + " " + f.name; }).join("\n") || "无成员或不透明类型")) : null) : null,
            el(
              "div",
              { className: "ig5-table-wrap" },
              subTab === "structs"
                ? el(
                    "table",
                    { className: "ig5-table ig5-mono" },
                    el("thead", null,
                      el("tr", null,
                        el("th", { style: { width: 70 } }, "序号"),
                        el("th", null, "类型/结构体名 (Type Name)"),
                        el("th", { style: { width: 90 } }, "大小 (字节)"),
                        el("th", { style: { width: 90 } }, "类型属性"),
                        el("th", { style: { width: 100, textAlign: "right" } }, "操作")
                      )
                    ),
                    el("tbody", null,
                      data.structs.map(function (st, idx) {
                        return el("tr", { key: idx },
                          el("td", { style: { color: "var(--dsw-alias-label-secondary)" } }, String(st.ordinal ?? "—")),
                          el("td", { style: { fontWeight: 600, color: "var(--dsw-alias-brand-primary)" } }, st.name),
                          el("td", null, st.size != null ? String(st.size) : "—"),
                          el("td", null, st.is_struct ? el("span", { className: "ig5-chip read" }, "struct") : "type"),
                          el("td", { style: { textAlign: "right" } },
                            el("button", {
                              className: "ig5-btn",
                              style: { fontSize: 11, padding: "2px 8px" },
                              onClick: function () { loadType(st.name); }
                            }, "字段 / 编辑声明")
                          )
                        );
                      }),
                      !data.structs.length ? el("tr", null, el("td", { colSpan: 5, style: { textAlign: "center", padding: 20, color: "var(--dsw-alias-label-secondary)" } }, "暂无自定义结构体。可用 ig5_struct action=define 定义并编译 C 结构体。")) : null
                    )
                  )
                : el(
                    "table",
                    { className: "ig5-table ig5-mono" },
                    el("thead", null,
                      subTab === "segments"
                        ? el("tr", null,
                            el("th", null, "段名称 (Name)"),
                            el("th", null, "起始地址 (Start)"),
                            el("th", null, "结束地址 (End)"),
                            el("th", null, "字节大小"),
                            el("th", null, "权限 (Perm)"),
                            el("th", null, "类别 (Class)")
                          )
                        : subTab === "imports"
                        ? el("tr", null,
                            el("th", null, "模块库 (Module)"),
                            el("th", null, "导入函数名 (Function Name)"),
                            el("th", null, "序号 (Ordinal)"),
                            el("th", null, "安全级别")
                          )
                        : el("tr", null,
                            el("th", null, "序号 (Ordinal)"),
                            el("th", null, "导出函数名 (Exported Name)"),
                            el("th", null, "地址 (EA)")
                          )
                    ),
                    el("tbody", null,
                      data.list.map(function (item, idx) {
                        if (subTab === "segments") {
                          return el("tr", { key: idx },
                            el("td", { style: { color: "var(--dsw-alias-brand-primary)", fontWeight: 600 } }, item.name),
                            el("td", null, item.start),
                            el("td", null, item.end),
                            el("td", null, item.size != null ? String(item.size) : "—"),
                            el("td", { style: { color: item.perm && item.perm.indexOf("w") !== -1 ? "var(--dsw-alias-state-warn-primary)" : "var(--dsw-alias-state-success-primary)" } }, item.perm),
                            el("td", { style: { color: "var(--dsw-alias-label-secondary)" } }, item.class)
                          );
                        } else if (subTab === "imports") {
                          var isDanger = /VirtualProtect|CreateProcess|WriteProcessMemory|LoadLibrary|WinExec|HttpSend/i.test(item.name || "");
                          return el("tr", { key: idx },
                            el("td", { style: { color: "var(--dsw-alias-label-secondary)" } }, item.module),
                            el("td", { style: { color: isDanger ? "var(--dsw-alias-state-error-primary)" : "var(--dsw-alias-label-primary)", fontWeight: isDanger ? 600 : 400 } }, item.name),
                            el("td", { style: { color: "var(--dsw-alias-label-secondary)" } }, String(item.ordinal ?? "-")),
                            el("td", null, isDanger ? el("span", { className: "ig5-chip write" }, "敏感 API") : "常规")
                          );
                        } else {
                          return el("tr", { key: idx },
                            el("td", { style: { color: "var(--dsw-alias-label-secondary)" } }, String(item.ordinal ?? idx)),
                            el("td", { style: { color: "var(--dsw-alias-state-success-primary)", fontWeight: 600 } }, item.name),
                            el("td", { style: { color: "var(--dsw-alias-brand-primary)" } }, item.ea)
                          );
                        }
                      })
                    )
                  )
            )
          );
        }

        /* ── Tab 4: 熵扫描与特征指纹 (Reverse Recon & Scan) ── */
        function Ig5ScanView(props) {
          var target = props.target;
          var engine = props.engine || "reverse";
          var scopeKey = engine + "\n" + normalizedTarget(target);
          var scanPair = react.useState({ data: null, loading: false, error: null });
          var scan = scanPair[0];
          var setScan = scanPair[1];

          var fpPair = react.useState(null);
          var fp = fpPair[0];
          var setFp = fpPair[1];

          react.useEffect(function () {
            if (!target) return;
            var alive = true;
            setScan({ data: null, loading: true });
            setFp(null);
            readData("scan", target, {}, engine, props.session)
              .then(function (data) { if (alive) setScan({ data: data, loading: false, scopeKey: scopeKey }); })
              .catch(function (e) { if (alive) setScan({ data: null, loading: false, error: String(e.message || e), scopeKey: scopeKey }); });

            readData("fingerprint", target, {}, engine, props.session)
              .then(function (data) { if (alive) setFp({ data: data, scopeKey: scopeKey }); })
              .catch(function () {});
            return function () { alive = false; };
          }, [target, engine]);

          var d = normalizeScan(scan.scopeKey === scopeKey ? scan.data : null);
          var visibleFp = fp && fp.scopeKey === scopeKey ? fp.data : null;
          var entropies = d.entropies, cryptos = d.crypto_markers, suspApi = d.suspicious_apis;
          fp = visibleFp;

          return el(
            "div",
            null,
            scan.scopeKey === scopeKey && scan.error ? el("p", { className: "ig5-error", role: "alert" }, scan.error) : null,
            scan.loading ? el("p", { className: "ig5-card-sub", role: "status" }, "读取有界扫描证据…") : null,
            d.truncated ? el("p", { className: "ig5-card-sub" }, "扫描包含采样或截断；未命中不代表整个文件不存在该特征。") : null,
            // 编译器与标准库指纹识别卡片
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🎯 编译器指纹与标准库识别 (" + engineName(engine) + ")"),
                fp ? el("span", { className: "ig5-chip read ig5-mono" }, "ABI: " + fp.abi) : null
              ),
              fp
                ? el(
                    "div",
                    null,
                    el(
                      "div",
                      { className: "ig5-stats-grid", style: { marginBottom: 10 } },
                      el("div", { className: "ig5-stat" },
                        el("span", { className: "ig5-stat-label" }, "总函数量"),
                        el("b", { className: "ig5-stat-value ig5-mono" }, String(fp.total_functions))
                      ),
                      el("div", { className: "ig5-stat" },
                        el("span", { className: "ig5-stat-label" }, engine === "ghidra" ? "外部／跳板函数" : "库标记函数 (Reverse)"),
                        el("b", { className: "ig5-stat-value ig5-mono", style: { color: "var(--dsw-alias-brand-primary)" } }, String(fp.library_functions_count)),
                        el("span", { className: "ig5-stat-sub" }, "占比 " + Math.round(fp.library_ratio * 100) + "%")
                      ),
                      el("div", { className: "ig5-stat" },
                        el("span", { className: "ig5-stat-label" }, "目标用户逻辑函数"),
                        el("b", { className: "ig5-stat-value ig5-mono", style: { color: "var(--dsw-alias-state-success-primary)" } }, String(fp.user_functions_count)),
                        el("span", { className: "ig5-stat-sub" }, "核心业务面")
                      )
                    ),
                    el("div", { className: "ig5-card-sub" },
                      "已识别标准库函数样例: " + (fp.sample_library_funcs || []).map(function (f) { return f.name; }).join(", ")
                    )
                  )
                : el("div", { className: "ig5-card-sub" }, "正在读取 " + engineName(engine) + " 指纹线索...")
            ),
            // 节段熵分析卡片
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "📊 节段香农熵分析 (Shannon Entropy · >7.2 疑似加密或加壳)"),
                el("span", { className: "ig5-chip read ig5-mono" }, entropies.length + " 个节段")
              ),
              el(
                "div",
                null,
                renderEntropyRibbon(entropies),
                entropies.map(function (e, idx) {
                  var entVal = Number(e.entropy || 0);
                  var isHigh = entVal >= 7.2;
                  var pct = Math.min(100, Math.round((entVal / 8.0) * 100));
                  return el(
                    "div",
                    { key: idx, style: { marginBottom: 10 } },
                    el(
                      "div",
                      { style: { display: "flex", justifyContent: "space-between", fontSize: 12, marginBottom: 3 } },
                      el("span", { className: "ig5-mono", style: { fontWeight: 600, color: isHigh ? "var(--dsw-alias-state-error-primary)" : "var(--dsw-alias-label-primary)" } },
                        e.name + (isHigh ? " · 高熵线索" : "")
                      ),
                      el("span", { className: "ig5-mono", style: { color: "var(--dsw-alias-label-secondary)" } }, entVal.toFixed(3) + " / 8.0")
                    ),
                    el(
                      "div",
                      { className: "ig5-track" },
                      el("div", {
                        className: "ig5-fill",
                        style: {
                          width: pct + "%",
                          background: isHigh ? "var(--dsw-alias-state-error-primary, #ef4444)" : "var(--dsw-alias-brand-primary, #3b82f6)"
                        }
                      })
                    )
                  );
                }),
                !entropies.length ? el("div", { className: "ig5-card-sub" }, "暂无段熵数据或样本未开启熵分析") : null
              )
            ),
            // 密码学常量特征卡片
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🔐 密码学特征与算法常数检出 (Crypto Markers)"),
                el("span", { className: "ig5-chip read ig5-mono" }, cryptos.length + " 处特征")
              ),
              el(
                "div",
                { style: { display: "flex", flexWrap: "wrap", gap: 6 } },
                cryptos.map(function (c, idx) {
                  return el("span", { key: idx, className: "ig5-chip read", title: c.ea || "" }, "常数: " + c.name + (c.ea ? " @ " + c.ea : ""));
                }),
                !cryptos.length ? el("span", { className: "ig5-card-sub" }, "当前扫描范围未命中已知常量。常量命中不证明算法用途或密钥。") : null
              )
            ),
            // 敏感 API 画像卡片
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🔍 密码学／通信／行为 API 线索"),
                el("span", { className: "ig5-chip read ig5-mono" }, suspApi.length + " 个导入线索")
              ),
              el(
                "div",
                { style: { display: "flex", flexWrap: "wrap", gap: 6 } },
                suspApi.map(function (a, idx) {
                  return el("span", { key: idx, className: "ig5-chip read", title: a.ea || a.externalAddress || "" }, (a.module ? a.module + "!" : "") + a.api + (a.category ? " · " + a.category : ""));
                }),
                !suspApi.length ? el("span", { className: "ig5-card-sub" }, "当前导入范围暂无已知 API 线索；动态解析和内联实现仍需追踪。") : null
              )
            ),
            // MITRE ATT&CK / capa 行为能力画像 + DIE 指纹 + FLOSS 混淆字符串卡片
            (d.capabilities.length || d.compilerFingerprints.length || (d.flossStrings && ((d.flossStrings.stackStrings && d.flossStrings.stackStrings.length) || (d.flossStrings.xorStrings && d.flossStrings.xorStrings.length)))) ? el(
              "div",
              { className: "ig5-card" },
              el("div", { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🛡️ ATT&CK 能力画像 (capa) · DIE 指纹 · FLOSS 混淆串"),
                el("span", { className: "ig5-chip read ig5-mono" }, d.capabilities.length + " 项能力")
              ),
              d.compilerFingerprints.length ? el("div", { style: { display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 8 } },
                d.compilerFingerprints.map(function (c, i) {
                  return el("span", { key: "die-" + i, className: "ig5-chip read" }, "DIE: " + (c.name || c.kind || "unknown") + (c.category ? " [" + c.category + "]" : ""));
                })
              ) : null,
              d.capabilities.length ? el("div", { style: { display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 8 } },
                d.capabilities.map(function (cap, i) {
                  return el("span", { key: "cap-" + i, className: "ig5-chip warn", title: (cap.tactic || "") + " " + (cap.attack || "") }, (cap.attack ? "[" + cap.attack + "] " : "") + (cap.name || cap.id));
                })
              ) : null,
              d.flossStrings && ((d.flossStrings.stackStrings && d.flossStrings.stackStrings.length) || (d.flossStrings.xorStrings && d.flossStrings.xorStrings.length)) ? el("div", { className: "ig5-card-sub ig5-mono" },
                "FLOSS 还原: " + (d.flossStrings.stackStrings || []).length + " 条栈字符串 · " + (d.flossStrings.xorStrings || []).length + " 条 XOR 加密字符串"
              ) : null
            ) : null
          );
        }

        // Capture reads are local snapshots. Starting listeners and sending requests only create composer drafts.
        function capturePreview(value, maximum) {
          var limit = maximum || 64000;
          var text = typeof value === "string" ? value : JSON.stringify(value === undefined ? null : value, null, 2);
          return { text: text.slice(0, limit), truncated: text.length > limit };
        }
        function buildCaptureDraft(action, parameters) {
          var read = ["export", "review", "inspect_payload", "materialize"].indexOf(action) !== -1;
          if (["start", "stop", "replay", "export", "review", "inspect_payload", "materialize"].indexOf(action) === -1) throw new Error("未知流量操作");
          return "请先调用 ig5_profile toolset=full，然后调用 " + (read ? "ig5_capture" : "ig5_capture_control") + "，参数：\n" + JSON.stringify(Object.assign({}, parameters || {}, { action: action }), null, 2);
        }
        function CaptureMessage(props) {
          var message = props.message;
          if (!message) return null;
          var body = message.body || {}, headers = capturePreview(message.headers || {}), preview = capturePreview(body.previewText !== undefined ? body.previewText : body.previewHex || "");
          return el("div", { className: "ig5-card" },
            el("b", null, props.label + (message.statusCode ? " · " + message.statusCode : "")),
            el("p", { className: "ig5-card-sub" }, "头部（敏感字段已脱敏）"),
            el("pre", { className: "ig5-code-box ig5-mono" }, headers.text),
            el("p", { className: "ig5-card-sub" }, "正文 · " + (body.bytes || 0) + " 字节 · " + (body.previewText !== undefined ? "文本预览" : "十六进制预览")),
            el("pre", { className: "ig5-code-box ig5-mono" }, preview.text),
            body.representation ? el("p", { className: "ig5-card-sub" }, body.representation) : null,
            body.ref ? el("p", { className: "ig5-card-sub ig5-mono" }, "捕获字节引用：" + body.ref) : null,
            body.truncated ? el("p", { className: "ig5-card-sub", role: "status" }, "正文捕获已截断；保留的字节不代表完整报文。") : null,
            body.previewTruncated || preview.truncated || headers.truncated ? el("p", { className: "ig5-card-sub" }, "当前预览已截断，可通过导出读取已保留的正文。") : null);
        }
        function Ig5InvestigationView(props) {
          var pagePair = react.useState("overview"), page = pagePair[0], setPage = pagePair[1];
          return el("div", null,
            el("div", { className: "ig5-kinds", role: "group", "aria-label": "调查工作区" },
              [{ id: "overview", label: "调查概览" }, { id: "knowledge", label: "研究资料与方法" }].map(function (tab) {
                return el("button", { key: tab.id, className: "ig5-gran-btn" + (page === tab.id ? " ig5-gran-on" : ""), "aria-pressed": page === tab.id, onClick: function () { setPage(tab.id); } }, tab.label);
              })),
            page === "knowledge" ? el(Ig5KnowledgeView, props) : el(Ig5InvestigationOverview, props));
        }
        function Ig5KnowledgeView(props) {
          var scope = JSON.stringify([props.target || "", props.engine || "", props.session && readIdentityFields.map(function (k) { return props.session[k]; })]);
          var queryPair = react.useState(""), query = queryPair[0], setQuery = queryPair[1];
          var kindPair = react.useState("methods"), kind = kindPair[0], setKind = kindPair[1];
          var categoryPair = react.useState(""), category = categoryPair[0], setCategory = categoryPair[1];
          var listPair = react.useState(null), list = listPair[0], setList = listPair[1];
          var detailPair = react.useState(null), detail = detailPair[0], setDetail = detailPair[1];
          var draftPair = react.useState(null), draft = draftPair[0], setDraft = draftPair[1];
          var notePair = react.useState(""), note = notePair[0], setNote = notePair[1];
          var gate = react.useRef(makeRequestGate()), detailGate = react.useRef(makeRequestGate()), owner = react.useRef(scope);
          if (owner.current !== scope) { owner.current = scope; gate.current.next(); detailGate.current.next(); }
          var visibleList = list && list.scope === scope ? list : null;
          var visible = detail && detail.scope === scope ? detail : null;
          var visibleDraft = draft && draft.scope === scope && visible && draft.sha256 === visible.ref.sha256 ? draft.text : "";
          function search(offset, previous, selectedKind) {
            var ticket = gate.current.next(); detailGate.current.next(); setDetail(null); setDraft(null); setNote("");
            var selected = selectedKind || kind;
            var request = previous ? Object.assign({}, previous, { offset: offset }) : { action: selected === "documents" ? "documents" : query.trim() ? "search" : "methods", query: query.trim() || undefined, category: selected === "documents" ? undefined : category || undefined, limit: 5, offset: 0 };
            setList({ scope: scope, loading: true, request: request, items: [] });
            readData("knowledge", "", request).then(function (data) {
              if (gate.current.isCurrent(ticket)) setList(Object.assign({}, data, { scope: scope, request: Object.assign({}, request, { generation: data.generation }) }));
            }).catch(function (e) { if (gate.current.isCurrent(ticket)) setList({ scope: scope, request: request, items: [], error: String(e.message || e) }); });
          }
          react.useEffect(function () { search(0); return function () { gate.current.next(); detailGate.current.next(); }; }, [scope]);
          function choose(ref, cursor) {
            var ticket = detailGate.current.next(), old = cursor ? visible : null;
            setDraft(null); setNote(""); setDetail({ scope: scope, ref: ref, loading: true });
            readData("knowledge", "", { action: "read", id: ref.id, sha256: ref.sha256, cursor: cursor }).then(function (data) {
              if (!detailGate.current.isCurrent(ticket)) return;
              if (!data.ref || data.ref.id !== ref.id || data.ref.sha256 !== ref.sha256 || old && (data.offset !== old.nextOffset || data.generation !== old.generation || data.bodySha256 !== old.bodySha256)) throw new Error("资料分页或版本已变化，请重新选择方法");
              setDetail(Object.assign({}, data, { scope: scope, body: (old ? old.body : "") + data.body }));
            }).catch(function (e) { if (detailGate.current.isCurrent(ticket)) setDetail({ scope: scope, ref: ref, error: String(e.message || e) }); });
          }
          function generateDraft() {
            if (!visible || !visible.metadata || visible.nextCursor) return;
            var context = { target: props.target || null, engine: props.engine || null, researchRecordState: visible.recordState || "reference-only", researchStateReason: visible.stateReason || null, observedScope: props.session ? Object.fromEntries(readIdentityFields.map(function (k) { return [k, props.session[k] === undefined ? null : props.session[k]]; })) : null };
            var value = "请先回读并核对下列研究资料，再结合当前调查列出已满足、缺失及冲突前提，提出可验证的下一步。资料本身不证明当前样本结论，执行仍通过原工具入口。\n"
              + JSON.stringify({ tool: "ig5_profile", arguments: { knowledge: { action: "read", ref: visible.ref } }, context: context }, null, 2);
            setDraft({ scope: scope, sha256: visible.ref.sha256, text: value });
          }
          function insert() {
            if (!visibleDraft || owner.current !== scope) return;
            try {
              var actions = props.inputActions;
              if (!actions || typeof actions.captureInsertion !== "function" || typeof actions.insertText !== "function") { setNote("请复制草稿到会话核对后发送。"); return; }
              var span = actions.captureInsertion();
              if (!actions.insertText("\n" + visibleDraft + "\n", span)) { setNote("编辑器内容已变化，请重新插入。"); return; }
              if (typeof actions.persistDraft === "function") actions.persistDraft();
              setNote("已插入草稿，尚未发送或执行。");
            } catch (e) { setNote(String(e.message || e)); }
          }
          var labels = { mba: "MBA / 位向量", "control-flow": "控制流", vm: "虚拟化保护", workflow: "研究方法", homology: "同源与类型", crypto: "加密与评测" };
          var isDocument = visible && visible.metadata && ["ig5-source-document-v1", "ig5-source-document-v2"].indexOf(visible.metadata.schema) !== -1;
          var sources = visible && visible.metadata ? isDocument ? [{ url: visible.metadata.sourceUrl, label: visible.metadata.author }] : visible.metadata.sources.map(function (source) { return { url: source.url, label: (source.repo || source.author || source.type) + (source.commit ? " · " + source.commit.slice(0, 12) : "") }; }) : [];
          return el("div", null,
            el("section", { className: "ig5-card" },
              el("div", { className: "ig5-card-title" }, el("b", null, "研究资料与方法"), el("span", { className: "ig5-card-sub" }, "按需查询 · 本地资料")),
              el("p", { className: "ig5-card-sub" }, "按需查阅方法与原文，核对前提后再验证。"),
              el("div", { className: "ig5-kinds", role: "group", "aria-label": "资料类型" }, ["methods", "documents"].map(function (value) { return el("button", { key: value, className: "ig5-gran-btn" + (kind === value ? " ig5-gran-on" : ""), "aria-pressed": kind === value, onClick: function () { setKind(value); search(0, null, value); } }, value === "methods" ? "方法" : "原文"); })),
              el("div", { className: "ig5-form-row" },
                el("input", { className: "ig5-input", "aria-label": "检索研究方法", placeholder: "MBA、控制流平坦化、VIP、加密…", maxLength: 256, value: query, onChange: function (e) { setQuery(e.target.value); }, onKeyDown: function (e) { if (e.key === "Enter") search(0); } }),
                kind === "methods" ? el("select", { className: "ig5-input", "aria-label": "研究方法类别", value: category, onChange: function (e) { setCategory(e.target.value); } }, el("option", { value: "" }, "全部类别"), Object.keys(labels).map(function (key) { return el("option", { key: key, value: key }, labels[key]); })) : null,
                el("button", { className: "ig5-btn", onClick: function () { search(0); } }, kind === "documents" ? "检索原文" : "检索方法"))),
            el("div", { className: "ig5-cols" },
              el("section", { className: "ig5-card ig5-col", style: { flex: "1 1 280px", minWidth: 0 }, "aria-label": "研究方法列表" },
                visibleList && visibleList.loading ? el("p", { role: "status" }, "检索研究资料…") : null,
                visibleList && visibleList.error ? el("p", { className: "ig5-error", role: "alert" }, visibleList.error) : null,
                visibleList && !visibleList.loading && !visibleList.error ? el("p", { className: "ig5-card-sub" }, "本次查询 " + (visibleList.request.query || (kind === "documents" ? "全部原文" : "全部方法")) + " · " + visibleList.total + " 项") : null,
                (visibleList && visibleList.items || []).map(function (row) { return el("button", { key: row.ref.id, className: "ig5-btn", style: { display: "block", width: "100%", textAlign: "left", marginBottom: 8, whiteSpace: "normal" }, onClick: function () { choose(row.ref); } },
                  el("b", null, row.title), el("div", { className: "ig5-card-sub" }, row.kind === "document" ? row.author + (row.contentKind === "original-note" ? " · 原创笔记" : " · 原文") : labels[row.category] + " · " + (row.integration === "research-only" ? "算法待接入" : "方法参考")),
                  row.matchedTerms && row.matchedTerms.length ? el("div", { className: "ig5-card-sub" }, "命中：" + row.matchedTerms.join("、")) : null); }),
                visibleList && !visibleList.loading && !visibleList.error && !visibleList.items.length ? el("p", null, "本索引未命中；可尝试其他术语。空结果不表示不存在相关研究。") : null,
                visibleList && !visibleList.loading && !visibleList.error ? el("div", { className: "ig5-form-row" },
                  el("button", { className: "ig5-btn", disabled: !visibleList.offset, onClick: function () { search(Math.max(0, visibleList.offset - 5), visibleList.request); } }, kind === "documents" ? "上一页原文" : "上一页方法"),
                  el("button", { className: "ig5-btn", disabled: visibleList.nextOffset === null, onClick: function () { search(visibleList.nextOffset, visibleList.request); } }, kind === "documents" ? "下一页原文" : "下一页方法")) : null),
              el("section", { className: "ig5-card ig5-col", style: { flex: "2 1 360px", minWidth: 0 }, "aria-label": "研究方法详情" },
                !visible ? el("p", { className: "ig5-card-sub" }, "选择方法，查看原始说明、适用前提与验证要求。") : null,
                visible && visible.loading ? el("p", { role: "status" }, "读取固定版本资料…") : null,
                visible && visible.error ? el("p", { className: "ig5-error", role: "alert" }, visible.error) : null,
                visible && visible.metadata ? el("div", null,
                  el("b", null, visible.metadata.title),
                  visible.recordState && visible.recordState !== "active" ? el("p", { className: "ig5-error", role: "status" }, (visible.recordState === "withdrawn" ? "此资料已撤回：" : "此资料已有新版：") + visible.stateReason + "；当前显示历史原件。") : null,
                  el("p", { className: "ig5-card-sub" }, isDocument ? visible.metadata.author + (visible.metadata.contentKind === "original-note" ? " · 原创笔记 · " : " · 研究原文 · ") + visible.metadata.license : "方法笔记 · " + (visible.metadata.integration === "research-only" ? "算法待接入" : "通过原工具核对")),
                  el("p", { className: "ig5-card-sub", "aria-label": "资料来源状态" }, "来源状态：" + (visible.recordState || "reference-only") + " · " + (visible.generation || "固定内置版本") + " · " + (visible.nextCursor ? "正文尚未读完" : "正文已完整读取") + "；资料不构成当前目标验证。"),
                  isDocument ? el("details", null, el("summary", null, "阅读提示"), visible.metadata.reviewNotes.map(function (note, index) { return el("p", { key: index, className: "ig5-card-sub" }, note); })) : null,
                  el("pre", { className: "ig5-mono", style: { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } }, visible.body),
                  visible.nextCursor ? el("button", { className: "ig5-btn", onClick: function () { choose(visible.ref, visible.nextCursor); } }, isDocument ? "继续读取原文" : "继续读取方法正文") : el("p", { className: "ig5-card-sub" }, isDocument ? "原文已读完" : "方法正文已读完"),
                  el("p", { className: "ig5-card-sub" }, "上游来源（外链）"),
                  sources.map(function (source, index) { var safe = false; try { var sourceUrl = new URL(source.url); safe = sourceUrl.protocol === "https:" && !sourceUrl.username && !sourceUrl.password; } catch (e) {} return el("div", { key: index }, safe ? el("a", { href: source.url, target: "_blank", rel: "noopener noreferrer", referrerPolicy: "no-referrer" }, source.label) : el("span", null, "来源地址不可用")); }),
                  visible.relatedReferences && visible.relatedReferences.length ? el("div", { style: { marginTop: 10 } }, el("span", { className: "ig5-card-sub" }, isDocument ? "关联方法 " : "参考原文 "), visible.relatedReferences.map(function (related) { return el("button", { key: related.ref.id, className: "ig5-btn", style: { margin: "0 4px 4px 0", whiteSpace: "normal", textAlign: "left" }, onClick: function () { choose(related.ref); } }, related.title); })) : null,
                  el("details", null, el("summary", null, "完整引用与验证边界"), el("pre", { className: "ig5-mono", style: { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } }, JSON.stringify({ ref: visible.ref, bodySha256: visible.bodySha256, generation: visible.generation, metadata: visible.metadata }, null, 2))),
                  el("button", { className: "ig5-btn", disabled: !!visible.nextCursor, onClick: generateDraft }, "生成方法应用草稿")) : null)),
            visibleDraft ? el("section", { className: "ig5-card" }, el("textarea", { className: "ig5-textarea ig5-mono", "aria-label": "研究方法草稿", value: visibleDraft, onChange: function (e) { setDraft({ scope: scope, sha256: visible.ref.sha256, text: e.target.value }); } }), el("button", { className: "ig5-btn", onClick: insert }, "插入方法草稿（待发送）")) : null,
            note ? el("p", { role: "status" }, note) : null);
        }
        function Ig5InvestigationOverview(props) {
          var scope = JSON.stringify([props.target, props.engine, props.session && readIdentityFields.map(function (k) { return props.session[k]; })]);
          var listPair = react.useState(null), list = listPair[0], setList = listPair[1];
          var selectedPair = react.useState(null), selected = selectedPair[0], setSelected = selectedPair[1];
          var detailPair = react.useState(null), detail = detailPair[0], setDetail = detailPair[1];
          var errorPair = react.useState(""), error = errorPair[0], setError = errorPair[1];
          var draftPair = react.useState(null), draft = draftPair[0], setDraft = draftPair[1];
          var gate = react.useRef(makeRequestGate());
          var owner = react.useRef(scope);
          if (owner.current !== scope) { owner.current = scope; gate.current.next(); }
          var visibleList = list && list.scope === scope ? list.data : null;
          var visible = detail && detail.scope === scope && selected && selected.scope === scope
            && detail.data.taskId === selected.id && detail.data.snapshot.taskRevision === selected.revision ? detail.data : null;
          var visibleDraft = visible && draft && draft.stamp === JSON.stringify(visible.snapshot) ? draft.text : "";
          function refresh() {
            var ticket = gate.current.next(); setSelected(null); setDetail(null); setDraft(null); setList(null); setError("");
            if (!props.target) return;
            readData("investigation", props.target, { action: "list" }, props.engine, props.session).then(function (data) {
              if (gate.current.isCurrent(ticket)) setList({ scope: scope, data: data });
            }).catch(function (e) { if (gate.current.isCurrent(ticket)) setError(String(e.message || e)); });
          }
          react.useEffect(function () { refresh(); return function () { gate.current.next(); }; }, [scope]);
          function choose(task) {
            var ticket = gate.current.next(); setSelected({ scope: scope, id: task.taskId, revision: task.taskRevision }); setDetail(null); setDraft(null); setError("");
            readData("investigation", props.target, { action: "brief", id: task.taskId, task_revision: task.taskRevision }, props.engine, props.session).then(function (data) {
              if (gate.current.isCurrent(ticket)) setDetail({ scope: scope, data: data });
            }).catch(function (e) { if (gate.current.isCurrent(ticket)) setError(String(e.message || e)); });
          }
          async function insert() {
            if (!visibleDraft) return;
            var insertionTicket = gate.current.next();
            try {
              var fresh = await readData("investigation", props.target, { action: "brief", id: visible.taskId, task_revision: visible.snapshot.taskRevision }, props.engine, props.session);
              if (!gate.current.isCurrent(insertionTicket) || owner.current !== scope) return;
              if (fresh.taskId !== visible.taskId || JSON.stringify(fresh.snapshot) !== JSON.stringify(visible.snapshot)) throw new Error("调查状态已变化，请刷新后重新生成草稿");
              var actions = props.inputActions;
              if (!actions || typeof actions.captureInsertion !== "function" || typeof actions.insertText !== "function") throw new Error("请复制草稿到会话核对后发送");
              var span = actions.captureInsertion();
              if (!actions.insertText("\n" + visibleDraft + "\n", span)) throw new Error("编辑器内容已变化，请重新插入");
              if (typeof actions.persistDraft === "function") actions.persistDraft();
              setError("已插入草稿，尚未发送或执行。");
            } catch (e) { setError(String(e.message || e)); }
          }
          function block(title, data, lines) {
            return el("section", { className: "ig5-card", "aria-label": title }, el("b", null, title),
              (lines || []).map(function (line, index) { return el("p", { key: index }, line); }),
              el("details", null, el("summary", null, "完整状态与来源"),
                el("pre", { className: "ig5-mono", style: { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } }, JSON.stringify(data, null, 2))));
          }
          return el("div", null,
            el("button", { className: "ig5-btn", onClick: refresh }, "刷新调查状态"),
            el("p", { className: "ig5-card-sub" }, "当前任务快照；任务、研究或数据库修订变化后请刷新。局部验证只适用于报告注明的属性与范围。"),
            error ? el("p", { role: "status" }, error) : null,
            visibleList ? (visibleList.tasks || []).map(function (task) { return el("button", { key: task.taskId, className: "ig5-btn", onClick: function () { choose(task); } }, task.goal || task.taskId); }) : null,
            visible ? el("div", null,
              block("问题与验收范围", { question: visible.question, acceptance: visible.acceptance, snapshot: visible.snapshot },
                [visible.question || "尚未填写调查问题", "验收：" + (visible.acceptance && visible.acceptance.status || "not-assessed") + "；任务修订：" + visible.snapshot.taskRevision]),
              block("事实、假设与未知", { observations: visible.observations, claims: visible.claims, research: visible.research, unknowns: visible.unknowns },
                ["当前有效观察 " + (visible.observations || []).length + " 项；未知 " + (visible.unknowns || []).length + " 项。",
                  visible.claims && visible.claims.hypothesis ? "调用者假设：" + visible.claims.hypothesis : "尚无调用者假设。",
                  visible.research ? "已有研究状态，合同、假设和未决义务见完整状态。" : "尚未建立结构化研究状态。"]),
              block("证据与完整报告引用", { stale: visible.staleEvidence, refs: visible.evidenceRefs, omitted: visible.omitted, nextCursor: visible.nextCursor, fullTask: visible.taskRef },
                ["报告引用 " + (visible.evidenceRefs || []).length + " 项；过期证据 " + (visible.staleEvidence || []).length + " 项。"].concat((visible.evidenceRefs || []).slice(0, 8).map(function (ref) {
                  return (ref.function && (ref.function.name || ref.function.ea) || ref.reportId || ref.snapshotId) + "：" + (ref.stale ? "已过期（" + (ref.staleReasons || []).join("、") + "）" : "当前引用") + "；完整性 " + (ref.reportIntegrity || "unknown");
                })).concat((visible.evidenceRefs || []).length > 8 ? ["其余引用见完整状态；省略不代表已核验。"] : [])),
              block("下一实验与原因", visible.nextExperiments,
                (visible.nextExperiments || []).slice(0, 3).map(function (experiment, index) { return (index + 1) + ". " + (experiment.rationale || experiment.kind || "读取完整实验说明"); })),
              el("section", { className: "ig5-card", "aria-label": "研究建议与条件" }, el("b", null, "研究建议与条件"),
                el("p", { className: "ig5-card-sub" }, "按需生成核对草稿。条件采用 true / false / unknown；建议和候选均需原工具独立验证。"),
                [{label:"生成实验建议草稿",request:{action:"experiment-shadow",mode:"shadow"}}, {label:"生成方法条件草稿",request:{action:"method-registry"}}, {label:"生成私有来源核对草稿",request:{action:"case-status"}}].map(function (item) { return el("button", {key:item.label,className:"ig5-btn",onClick:function(){setDraft({stamp:JSON.stringify(visible.snapshot),text:"核对当前任务、合同与来源后读取；不执行实验：\n"+JSON.stringify({tool:"ig5_workspace",arguments:{target:props.target,engine:props.engine,workspace:Object.assign({id:visible.taskId},item.request)}},null,2)});}},item.label); })),
              block("工作、验收与资源清理", { work: visible.workStatus, acceptance: visible.acceptance, cleanup: visible.resourceStatus, failures: visible.recentFailures },
                ["工作：" + (visible.workStatus || "unknown") + "；验收：" + (visible.acceptance && visible.acceptance.status || "not-assessed") + "；资源清理：" + (visible.resourceStatus || "unknown"),
                  "最近失败 " + (visible.recentFailures || []).length + " 项；失败原因和完整来源见完整状态。"]),
              (visible.nextExperiments || []).filter(function (x) { return x.request; }).map(function (x, i) { return el("button", { key: i, className: "ig5-btn", onClick: function () {
                setDraft({ stamp: JSON.stringify(visible.snapshot), text: "核对当前调查身份与修订后，通过原工具入口继续：\n" + JSON.stringify(x.request, null, 2) });
              } }, "生成实验草稿 " + (i + 1)); }),
              visibleDraft ? el("div", null, el("textarea", { className: "ig5-textarea", "aria-label": "调查实验草稿", value: visibleDraft, onChange: function (e) { setDraft({ stamp: JSON.stringify(visible.snapshot), text: e.target.value }); } }),
                el("button", { className: "ig5-btn", onClick: insert }, "插入调查草稿（待发送）")) : null) : null);
        }

        function Ig5CaptureView(props) {
          var statusPair = react.useState({ data: null, loading: false, error: "" }), status = statusPair[0], setStatus = statusPair[1];
          var historyPair = react.useState({ items: [], offset: 0, ready: false }), history = historyPair[0], setHistory = historyPair[1];
          var detailPair = react.useState(null), detail = detailPair[0], setDetail = detailPair[1];
          var scopePair = react.useState(""), scope = scopePair[0], setScope = scopePair[1];
          var portPair = react.useState("0"), port = portPair[0], setPort = portPair[1];
          var tlsPair = react.useState(false), tlsEnabled = tlsPair[0], setTlsEnabled = tlsPair[1];
          var draftPair = react.useState(""), draft = draftPair[0], setDraft = draftPair[1];
          var noticePair = react.useState(""), notice = noticePair[0], setNotice = noticePair[1];
          var statusGate = react.useRef(makeRequestGate()), historyGate = react.useRef(makeRequestGate()), detailGate = react.useRef(makeRequestGate());
          var sessionId = status.data && status.data.session_id;
          var selected = detail && detail.data;
          var websocket = selected && selected.protocol === "websocket";
          var deliveredBody = selected && selected.response && selected.response.body;
          var deliveredHeaders = selected && selected.response && selected.response.headers || {};
          var deliveredEncoding = String(deliveredHeaders["content-encoding"] || "identity");
          var hasDeliveredPayload = !!(selected && !selected.encrypted && !selected.websocketHandshake && deliveredBody && deliveredBody.ref && deliveredBody.bytes > 0 && (!websocket || selected.websocket && selected.websocket.direction === "server_to_client"));
          var deliveredPartial = !!(selected && (!selected.complete || selected.response && selected.response.truncated || deliveredBody && deliveredBody.truncated || selected.response && selected.response.statusCode === 206 || deliveredHeaders["content-range"] || websocket && selected.websocket && (!selected.websocket.fin || selected.websocket.opcode === 0)));
          var deliveredNeedsDecoding = deliveredEncoding.trim().toLowerCase() !== "identity" || !!(websocket && selected.websocket && (selected.websocket.compressed || [1, 2].indexOf(selected.websocket.opcode) === -1));
          function resetHistory() { historyGate.current.next(); detailGate.current.next(); setHistory({ items: [], offset: 0, ready: false }); setDetail(null); setDraft(""); setNotice(""); }
          function refreshStatus() {
            var ticket = statusGate.current.next(); resetHistory();
            setStatus({ data: null, loading: true, error: "" });
            readData("capture_status").then(function (data) {
              if (!statusGate.current.isCurrent(ticket)) return;
              if (!data || typeof data.running !== "boolean") throw new Error("流量状态格式无效");
              setStatus({ data: data, loading: false, error: "" });
            }).catch(function (error) { if (statusGate.current.isCurrent(ticket)) setStatus({ data: null, loading: false, error: String(error.message || error) }); });
          }
          react.useEffect(function () {
            refreshStatus();
            return function () { statusGate.current.next(); historyGate.current.next(); detailGate.current.next(); };
          }, []);
          function readHistory(offset) {
            var ticket = historyGate.current.next(), expectedSession = sessionId;
            detailGate.current.next(); setDetail(null); setDraft(""); setNotice("");
            setHistory({ items: [], offset: offset, loading: true, ready: false });
            readData("capture_history", "", { offset: offset, limit: 20, session_id: expectedSession }).then(function (data) {
              if (!historyGate.current.isCurrent(ticket)) return;
              if (!data || !Array.isArray(data.items) || data.items.length > 20 || (expectedSession && data.session_id !== expectedSession) || data.items.some(function (item) { return !item || typeof item.id !== "string" || item.session_id !== data.session_id; })) throw new Error("流量会话已变化或数据格式无效，请刷新状态后重试");
              setHistory(Object.assign({}, data, { offset: offset, loading: false, ready: true }));
            }).catch(function (error) { if (historyGate.current.isCurrent(ticket)) setHistory({ items: [], offset: offset, loading: false, ready: false, error: String(error.message || error) }); });
          }
          function inspect(item) {
            var ticket = detailGate.current.next(); setDraft(""); setNotice(""); setDetail({ id: item.id, loading: true });
            readData("capture_detail", "", { id: item.id, session_id: item.session_id }).then(function (data) {
              if (!detailGate.current.isCurrent(ticket)) return;
              if (!data || data.id !== item.id || data.session_id !== item.session_id) throw new Error("流量详情身份已变化，请重新读取");
              setDetail({ id: item.id, data: data, loading: false });
            }).catch(function (error) { if (detailGate.current.isCurrent(ticket)) setDetail({ id: item.id, loading: false, error: String(error.message || error) }); });
          }
          function createDraft(action, body) {
            try {
              var args = {};
              if (action === "start") {
                var entries = scope.split(/[,\n]/).map(function (value) { return value.trim(); }).filter(Boolean);
                if (!entries.length || entries.length > 32 || entries.some(function (value) {
                  try {
                    var origin = new URL(value);
                    return value.length > 2048 || /[\\\s]/.test(value) || ["http:", "https:"].indexOf(origin.protocol) === -1 || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash;
                  } catch (_) { return true; }
                })) throw new Error("请填写明确的 HTTP/HTTPS 目标范围，仅协议、主机和端口，多个地址用换行或逗号分隔");
                if (!/^\d{1,5}$/.test(port) || Number(port) > 65535) throw new Error("监听端口须为 0–65535，0 表示自动分配");
                args = { port: Number(port), scope: entries };
                if (tlsEnabled) args.tls = true;
              } else if (action === "stop") {
                if (sessionId) args.session_id = sessionId;
              } else if (["replay", "export", "review", "inspect_payload", "materialize"].indexOf(action) !== -1) {
                if (!selected || selected.encrypted) throw new Error("请先读取一条可用的明文 HTTP 记录");
                if ((action === "replay" || action === "review") && (websocket || selected.websocketHandshake)) throw new Error("WebSocket 帧或升级握手请使用载荷导出，不支持 HTTP 重放或被动检查");
                if (action === "replay" && (!selected.complete || selected.request && selected.request.truncated)) throw new Error("重放需要完整捕获的请求，请核对完整性状态");
                if (action === "inspect_payload" || action === "materialize") {
                  if (!hasDeliveredPayload) throw new Error("当前记录没有可用的服务端下发载荷，请选择响应或服务端 WebSocket 帧");
                  if (action === "materialize" && deliveredPartial) throw new Error("载荷尚不完整，请先补齐资源或重组分片；可先分析或导出已捕获字节");
                  if (action === "materialize" && deliveredNeedsDecoding) throw new Error("载荷仍有编码或不支持的帧类型，请先解码或重组后保存逆向样本");
                }
                args = { id: selected.id, session_id: selected.session_id };
                if (action === "export" || action === "inspect_payload" || action === "materialize") args.body = body;
              }
              setDraft(buildCaptureDraft(action, args)); setNotice("已生成可编辑草稿，尚未发送或执行。");
            } catch (error) { setNotice(String(error.message || error)); }
          }
          function insertDraft() {
            try {
              var actions = props.inputActions;
              if (!actions || typeof actions.captureInsertion !== "function" || typeof actions.insertText !== "function") { setNotice("请复制下方草稿到会话，核对参数后发送。"); return; }
              var insertion = actions.captureInsertion();
              if (!draft) return;
              if (!actions.insertText("\n" + draft + "\n", insertion)) { setNotice("编辑器内容已变化，请重新插入或复制草稿。"); return; }
              if (typeof actions.persistDraft === "function") actions.persistDraft();
              setNotice("已插入会话草稿，尚未发送或执行。");
            } catch (error) { setNotice("插入失败：" + String(error.message || error)); }
          }
          return el("div", null,
            el("div", { className: "ig5-card" },
              el("div", { className: "ig5-card-title-text" }, "🌐 五代流量捕获"),
              el("p", { className: "ig5-card-sub" }, "独立本机 HTTP/HTTPS 代理。启动后将目标应用的代理配置为下方监听地址，显式读取捕获记录。HTTPS 明文需要启用解密并由目标客户端信任捕获 CA；未启用时 CONNECT 仅保留加密隧道元数据。"),
              el("button", { className: "ig5-btn", disabled: status.loading, onClick: refreshStatus }, "刷新捕获状态"),
              status.loading ? el("p", { role: "status" }, "读取捕获状态…") : null,
              status.error ? el("p", { className: "ig5-error", role: "alert" }, status.error) : null,
              status.data ? el("div", null,
                el("p", { className: "ig5-mono" }, status.data.running ? "监听中 · " + status.data.host + ":" + status.data.port : "捕获已停止"),
                el("p", { className: "ig5-card-sub" }, status.data.tlsInterceptEnabled ? "HTTPS 解密已启用 · 客户端需信任本机捕获 CA" : "HTTPS 解密未启用 · CONNECT 正文保持加密"),
                status.data.tlsInterceptEnabled && status.data.certificate ? el("div", null,
                  el("p", { className: "ig5-card-sub ig5-mono" }, "客户端信任证书：" + status.data.certificate.certificatePath),
                  el("p", { className: "ig5-card-sub ig5-mono" }, "SHA-256 指纹：" + status.data.certificate.fingerprint256)) : null,
                el("p", { className: "ig5-card-sub" }, "已保留 " + (status.data.stored || 0) + " 条 · 丢弃 " + (status.data.dropped || 0) + " 条"),
                status.data.scope && status.data.scope.length ? el("p", { className: "ig5-card-sub" }, "当前范围：" + status.data.scope.join(", ")) : null,
                sessionId ? el("p", { className: "ig5-card-sub ig5-mono" }, "捕获会话：" + sessionId) : null) : null,
              el("div", { className: "ig5-form-row" },
                el("input", { className: "ig5-input", "aria-label": "捕获目标范围", value: scope, placeholder: "http://localhost:3000（明确目标范围）", onChange: function (event) { setScope(event.target.value); setDraft(""); } }),
                el("input", { className: "ig5-input", "aria-label": "捕获监听端口", value: port, inputMode: "numeric", onChange: function (event) { setPort(event.target.value); setDraft(""); } })),
              el("label", { className: "ig5-card-sub" }, el("input", { type: "checkbox", "aria-label": "启用 HTTPS 解密", checked: tlsEnabled, onChange: function (event) { setTlsEnabled(event.target.checked); setDraft(""); } }), "启用 HTTPS 解密（需在目标客户端信任捕获 CA）"),
              el("div", { className: "ig5-form-row" },
                el("button", {
                  className: "ig5-btn ig5-btn-primary",
                  onClick: function () {
                    var entries = scope.split(/[,\n]/).map(function (v) { return v.trim(); }).filter(Boolean);
                    if (!entries.length) { setNotice("请先填写明确的 HTTP/HTTPS 目标范围（如 http://localhost:3000）"); return; }
                    setNotice("⚡ 正在请求启动本机捕获代理…");
                    var startArgs = { action: "start", port: Number(port || 0), scope: entries };
                    if (tlsEnabled) startArgs.tls = true;
                    runWorkbenchAction("ig5_capture_control", startArgs)
                      .then(function () { setNotice("✓ 捕获代理已启动"); refreshStatus(); })
                      .catch(function (err) { setNotice("启动失败: " + String(err.message || err)); });
                  }
                }, "⚡ 一键启动代理"),
                el("button", {
                  className: "ig5-btn",
                  onClick: function () {
                    setNotice("正在停止本机捕获代理…");
                    runWorkbenchAction("ig5_capture_control", Object.assign({ action: "stop" }, sessionId ? { session_id: sessionId } : {}))
                      .then(function () { setNotice("✓ 捕获代理已停止"); refreshStatus(); })
                      .catch(function (err) { setNotice("停止失败: " + String(err.message || err)); });
                  }
                }, "⏹ 一键停止代理"),
                el("button", { className: "ig5-btn", onClick: function () { createDraft("start"); } }, "生成启动草稿"),
                el("button", { className: "ig5-btn", onClick: function () { createDraft("stop"); } }, "生成停止草稿"))),
            el("div", { className: "ig5-card" },
              el("div", { className: "ig5-form-row" },
                el("b", null, "HTTP 捕获记录"),
                el("button", { className: "ig5-btn", disabled: status.loading || history.loading || !sessionId, onClick: function () { readHistory(0); } }, "读取最新记录"),
                el("button", { className: "ig5-btn", disabled: history.loading || !history.ready || history.offset < 20, onClick: function () { readHistory(Math.max(0, history.offset - 20)); } }, "上一页流量"),
                el("button", { className: "ig5-btn", disabled: history.loading || !history.ready || !history.hasMore, onClick: function () { readHistory(history.offset + 20); } }, "下一页流量")),
              history.loading ? el("p", { role: "status" }, "读取本机捕获记录…") : null,
              history.error ? el("p", { className: "ig5-error", role: "alert" }, history.error) : null,
              !history.ready && !history.loading && !history.error ? el("p", { className: "ig5-card-sub" }, "按需读取，每页最多 20 条；不会自动轮询流量。") : null,
              history.ready ? el("p", { className: "ig5-card-sub" }, "偏移 " + history.offset + " · 本页 " + history.items.length + " 条" + (Number.isSafeInteger(history.total) ? " · 共 " + history.total + " 条" : "")) : null,
              history.ready && !history.items.length ? el("p", { className: "ig5-card-sub" }, "当前页没有捕获记录。") : null,
              history.items.length ? el("div", { className: "ig5-table-wrap" }, el("table", { className: "ig5-table ig5-mono" },
                el("thead", null, el("tr", null, ["请求", "状态", "正文/完整性"].map(function (label) { return el("th", { key: label }, label); }))),
                el("tbody", null, history.items.map(function (item) { return el("tr", { key: item.id, className: detail && detail.id === item.id ? "selected" : "" },
                  el("td", null, el("button", { className: "ig5-btn", onClick: function () { inspect(item); }, title: item.url }, String(item.method || "HTTP") + " " + String(item.url || "").slice(0, 180))),
                  el("td", null, item.statusCode || "待完成"),
                  el("td", null, item.encrypted ? "CONNECT 加密隧道" : item.protocol === "websocket" ? "WebSocket 帧" : item.truncated ? "已截断" : item.complete ? "已完成" : "捕获中")); })))) : null),
            detail && detail.loading ? el("p", { role: "status" }, "读取选中报文…") : null,
            detail && detail.error ? el("p", { className: "ig5-error", role: "alert" }, detail.error) : null,
            selected ? el("div", { className: "ig5-card" },
              el("b", { className: "ig5-mono" }, selected.method + " " + selected.url),
              selected.tlsDecrypted ? el("p", { className: "ig5-card-sub" }, "HTTPS 明文 · 来自已启用的本机 TLS 解密会话") : null,
              websocket && selected.websocket ? el("div", { className: "ig5-card-sub" },
                el("p", null, "WebSocket 帧 · " + (selected.websocket.direction === "client_to_server" ? "客户端 → 服务端" : "服务端 → 客户端") + " · opcode " + selected.websocket.opcode + " · FIN=" + String(selected.websocket.fin)),
                el("p", null, selected.websocket.compressed ? "压缩帧：载荷保留压缩编码，尚未解压或重组消息。" : "载荷已去掩码；按帧保存，尚未重组消息。"),
                el("p", null, selected.websocket.fin && selected.websocket.opcode !== 0 ? "FIN 已设置；单帧记录不证明完整会话或应用消息语义。" : "分片／延续帧：导出载荷不代表完整应用消息。")) : null,
              selected.websocketHandshake ? el("p", { className: "ig5-card-sub" }, "WebSocket 升级握手，后续帧单独保存。") : null,
              selected.encrypted ? el("p", { className: "ig5-card-sub" }, "HTTPS CONNECT 加密隧道：当前仅有连接元数据，没有解密后的 HTTP 请求或响应正文。") : el("div", null,
                el(CaptureMessage, { label: websocket ? "客户端载荷" : "请求", message: selected.request }), el(CaptureMessage, { label: websocket ? "服务端载荷" : "响应", message: selected.response }),
                !websocket && !selected.websocketHandshake ? el("button", {
                  className: "ig5-btn ig5-btn-primary",
                  disabled: !selected.complete || selected.request && selected.request.truncated,
                  onClick: function () {
                    setNotice("⚡ 正在请求重放所选 HTTP 请求…");
                    runWorkbenchAction("ig5_capture_control", { action: "replay", id: selected.id, session_id: selected.session_id })
                      .then(function (res) { setNotice("✓ 请求重放完成 · 状态码: " + ((res && res.statusCode) || "已返回")); })
                      .catch(function (err) { setNotice("重放失败: " + String(err.message || err)); });
                  }
                }, "⚡ 提交重放") : null,
                !websocket && !selected.websocketHandshake ? el("button", { className: "ig5-btn", disabled: !selected.complete || selected.request && selected.request.truncated, onClick: function () { createDraft("replay"); } }, "生成重放草稿") : null,
                !websocket && !selected.websocketHandshake ? el("button", { className: "ig5-btn", onClick: function () { createDraft("review"); } }, "生成被动检查草稿") : null,
                el("button", { className: "ig5-btn", disabled: !selected.request || !selected.request.body || !selected.request.body.ref, onClick: function () { createDraft("export", "request"); } }, "生成请求正文导出草稿"),
                el("button", { className: "ig5-btn", disabled: !selected.response || !selected.response.body || !selected.response.body.ref, onClick: function () { createDraft("export", "response"); } }, "生成响应正文导出草稿"),
                el("div", { className: "ig5-card", style: { marginTop: 12 } },
                  el("b", null, "下发载荷 → 静态逆向"),
                  el("p", { className: "ig5-card-sub" }, "下发载荷是本次响应或服务端帧实际返回的内容，不能据此看到未返回的服务器内部代码。下方操作只生成会话草稿；查看、分析或保存脚本均不执行脚本。"),
                  el("p", { className: "ig5-card-sub" }, "先分析载荷格式与编码，再保存样本；后续按格式、架构与引擎实际支持选择静态分析。"),
                  deliveredEncoding.trim().toLowerCase() !== "identity" ? el("p", { className: "ig5-card-sub" }, "响应 Content-Encoding：" + deliveredEncoding.slice(0, 128) + "；需先在预算内解码，编码字节不能直接视为逆向样本。") : null,
                  websocket && selected.websocket && selected.websocket.compressed ? el("p", { className: "ig5-card-sub" }, "WebSocket 压缩载荷需结合协商参数与上下文解压；单帧字节尚不是已解码的文件。") : null,
                  websocket && selected.websocket && [1, 2].indexOf(selected.websocket.opcode) === -1 ? el("p", { className: "ig5-card-sub" }, "当前是 WebSocket 延续帧或控制帧，不能直接视为完整下发文件。") : null,
                  deliveredPartial ? el("p", { className: "ig5-card-sub", role: "status" }, "载荷尚不完整：捕获中断、正文截断、HTTP 部分资源或 WebSocket 分片需先补齐；可分析已捕获字节，暂不保存为完整逆向样本。") : null,
                  !hasDeliveredPayload ? el("p", { className: "ig5-card-sub" }, "当前记录没有可用的服务端下发正文。") : null,
                  el("button", { className: "ig5-btn", disabled: !hasDeliveredPayload, onClick: function () { createDraft("inspect_payload", "response"); } }, "分析下发载荷"),
                  el("button", { className: "ig5-btn", disabled: !hasDeliveredPayload || deliveredPartial || deliveredNeedsDecoding, onClick: function () { createDraft("materialize", "response"); } }, "保存为逆向样本")))) : null,
            draft ? el("div", { className: "ig5-card" }, el("textarea", { className: "ig5-textarea ig5-mono", "aria-label": "待发送流量工具草稿", value: draft, onChange: function (event) { setDraft(event.target.value); } }), el("button", { className: "ig5-btn", onClick: insertDraft }, "插入会话草稿（待发送）")) : null,
            notice ? el("p", { className: "ig5-card-sub", role: "status" }, notice) : null);
        }

        function AnalysisDraft(props) {
          var lanePair = react.useState("crypto"), lane = lanePair[0], setLane = lanePair[1];
          var actionPair = react.useState("inspect"), action = actionPair[0], setAction = actionPair[1];
          var inputPair = react.useState("path"), inputType = inputPair[0], setInputType = inputPair[1];
          var valuePair = react.useState(""), value = valuePair[0], setValue = valuePair[1];
          var producerPair = react.useState(""), producer = producerPair[0], setProducer = producerPair[1];
          var parametersPair = react.useState("{}"), parameters = parametersPair[0], setParameters = parametersPair[1];
          var draftPair = react.useState(""), draft = draftPair[0], setDraft = draftPair[1];
          var noticePair = react.useState(""), notice = noticePair[0], setNotice = noticePair[1];
          var draftScopePair = react.useState(null), draftScope = draftScopePair[0], setDraftScope = draftScopePair[1];
          var scope = (props.engine || "") + "\n" + normalizedTarget(props.target);
          var visibleDraft = draftScope === scope ? draft : "";
          react.useEffect(function () { setDraft(""); setNotice(""); }, [props.target, props.engine]);
          function createDraft() {
            try {
              if (!value.trim()) throw new Error("请填写输入文件、引用或编码字节");
              var input = inputType === "path" ? { path: value.trim() } : inputType === "ref" ? { ref: value.trim() } : { encoding: inputType, data: value.trim() };
              if (inputType === "ref" && producer.trim()) {
                if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(producer.trim())) throw new Error("来源报告 ID 必须为 UUID");
                input.result_id = producer.trim();
              }
              setDraft(buildAnalysisDraft(lane, action, input, parameters, props.target, props.engine)); setDraftScope(scope); setNotice("草稿已生成，尚未发送或执行。");
            } catch (e) { setNotice(String(e.message || e)); }
          }
          function insert() {
            try {
              var actions = props.inputActions;
              if (!actions || typeof actions.captureInsertion !== "function" || typeof actions.insertText !== "function") { setNotice("请复制草稿到会话，核对参数后发送。"); return; }
              var span = actions.captureInsertion();
              if (!visibleDraft) return;
              if (!actions.insertText("\n" + visibleDraft + "\n", span)) { setNotice("编辑器内容已变化，请重新插入或复制草稿。"); return; }
              if (typeof actions.persistDraft === "function") actions.persistDraft();
              setNotice("已插入会话草稿，尚未发送或执行。");
            } catch (e) { setNotice("插入失败：" + String(e.message || e)); }
          }
          return el("div", { className: "ig5-card" },
            el("div", { className: "ig5-card-title-text" }, "建立解密／协议分析草稿"),
            el("p", { className: "ig5-card-sub" }, "请提供数据来源和参数。可提交分析请求或生成会话草稿，执行权限由宿主决定。"),
            el("div", { className: "ig5-form-row" },
              el("select", { className: "ig5-input", "aria-label": "数据分析领域", value: lane, onChange: function (e) { setLane(e.target.value); setAction("inspect"); setParameters("{}"); setDraft(""); } }, el("option", { value: "crypto" }, "解密与配置"), el("option", { value: "protocol" }, "协议与报文")),
              el("select", { className: "ig5-input", "aria-label": "数据分析操作", value: action, onChange: function (e) { setAction(e.target.value); setDraft(""); } }, (lane === "crypto" ? ["inspect", "transform", "recover", "verify"] : ["inspect", "capture", "decode", "infer", "state_infer", "state_validate"]).map(function (item) { return el("option", { key: item, value: item }, item); })),
              el("select", { className: "ig5-input", "aria-label": "分析数据来源", value: inputType, onChange: function (e) { setInputType(e.target.value); setDraft(""); } }, ["path", "ref", "hex", "base64"].map(function (item) { return el("option", { key: item, value: item }, item); }))),
            el("input", { className: "ig5-input ig5-mono", "aria-label": "分析输入文件或字节", value: value, placeholder: inputType === "path" ? "本机输入文件路径" : inputType === "ref" ? "sha256:…" : "完整编码字节", onChange: function (e) { setValue(e.target.value); setDraft(""); } }),
            inputType === "ref" ? el("input", { className: "ig5-input ig5-mono", "aria-label": "来源分析报告 ID", value: producer, placeholder: "来源报告 UUID（填写后保留引用链；省略则无绑定来源）", onChange: function (e) { setProducer(e.target.value); setDraft(""); } }) : null,
            action === "recover" ? el("p", { className: "ig5-card-sub" }, "自动恢复在预算内搜索单字节／重复 XOR，或验证显式候选及 key_source 提取的 AES 密钥。统计评分是候选；提供已知明文、expected 或 GCM 认证可核验。密钥只保存敏感引用，完整候选可用 recipe.key_ref 复用，不自动展开密钥字节。") : null,
            action === "infer" ? el("p", { className: "ig5-card-sub" }, "推导消息边界、长度字段、端序与字段候选；未知流起点保留不确定性。独立 holdout_samples 用于验证，不能用训练样本自证。候选 framing／schema 可复制到 decode，decodeInput 的 startOffset／byteLength 对应 offset／length；原始前缀与尾部保留在来源引用。字段含义与状态机仍需人工确认。") : null,
            action === "state_infer" || action === "state_validate" ? el("p", { className: "ig5-card-sub" }, "输入为明确会话边界的方向／符号轨迹 JSON，可由 ig5_capture state_trace 导出。state_infer 构建观察模型与可选合并假设；state_validate 需要已保存的 state_model.result_id 和新轨迹。接受、拒绝只针对该模型，未观测的服务器状态保持未知。") : null,
            el("textarea", { className: "ig5-textarea ig5-mono", "aria-label": "分析附加参数 JSON", value: parameters, onChange: function (e) { setParameters(e.target.value); setDraft(""); }, placeholder: "recovery / recipe / expected，或 inference / schema / framing 的 JSON 参数" }),
            el("div", { className: "ig5-form-row" },
              el("button", { className: "ig5-btn", onClick: function () { setParameters(JSON.stringify(analysisTemplate(lane, action), null, 2)); setDraft(""); setNotice("已填入可编辑参数模板，请核对数据边界与验证证据。"); } }, "填入分析参数模板"),
              el("button", { className: "ig5-btn", onClick: createDraft }, "生成分析草稿"),
              el("button", {
                className: "ig5-btn ig5-btn-primary",
                onClick: function () {
                  try {
                    if (!value.trim()) throw new Error("请填写输入文件、引用或编码字节");
                    var input = inputType === "path" ? { path: value.trim() } : inputType === "ref" ? { ref: value.trim() } : { encoding: inputType, data: value.trim() };
                    if (inputType === "ref" && producer.trim()) {
                      if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(producer.trim())) throw new Error("来源报告 ID 必须为 UUID");
                      input.result_id = producer.trim();
                    }
                    var built = buildAnalysisDraft(lane, action, input, parameters, props.target, props.engine);
                    var args = JSON.parse(built.slice(built.indexOf("{")));
                    setNotice("⚡ 正在提交 ig5_" + lane + " (" + action + ")…");
                    runWorkbenchAction("ig5_" + lane, args)
                      .then(function (res) { setNotice("✓ 分析完成 · 报告 ID: " + ((res && (res.id || res.resultId)) || "已落盘，请点击下方「刷新分析结果」查看")); })
                      .catch(function (err) { setNotice("分析失败: " + String(err.message || err)); });
                  } catch (e) { setNotice(String(e.message || e)); }
                }
              }, "⚡ 提交分析")),
            visibleDraft ? el("div", null, el("textarea", { className: "ig5-textarea ig5-mono", "aria-label": "待发送数据分析草稿", value: visibleDraft, onChange: function (e) { setDraft(e.target.value); } }), el("button", { className: "ig5-btn", onClick: insert }, "插入会话草稿（待发送）")) : null,
            notice ? el("p", { className: "ig5-card-sub", role: "status" }, notice) : null);
        }

        function analysisReuseDraft(report, candidate, kind) {
          if (!report || !report.id || !report.input || !report.input.ref || report.input.sensitive) throw new Error("报告缺少可复用的输入引用。");
          var input = { ref: report.input.ref, result_id: report.id }, parameters;
          if (kind === "crypto") {
            if (candidate.kind !== "xor" || !candidate.keyComplete || !candidate.keyMaterial || !candidate.keyMaterial.dataRef || !candidate.keyMaterial.dataRef.sensitive) throw new Error("此候选需要补齐密钥或显式 AES 参数，请使用参数编辑器。");
            parameters = { recipe: { kind: "xor", key_ref: { ref: candidate.keyMaterial.dataRef.ref, result_id: report.id } } };
          } else {
            if (!report.value || !report.value.inference || report.value.inference.format !== "stream" || candidate.evidence && candidate.evidence.origin && candidate.evidence.origin.flowId) throw new Error("请先选择正确方向的重组流或完整消息，不能把捕获容器当成报文解码。");
            var range = candidate.decodeInput;
            if (!range || !Number.isSafeInteger(range.startOffset) || range.startOffset < 0 || !Number.isSafeInteger(range.byteLength) || range.byteLength < 1) throw new Error("候选没有完整的解码字节范围。");
            parameters = { framing: candidate.framing, schema: candidate.schema, offset: range.startOffset, length: range.byteLength };
          }
          var association = report.association || {};
          return buildAnalysisDraft(kind, kind === "crypto" ? "transform" : "decode", input, JSON.stringify(parameters), association.target, association.engine);
        }

        function FusionEvidence(props) {
          var report=props.report||{},v=report.fusion&&report.fusion.value||report.value||{},s=v.summary||{},schema=v.schema||"",rows=[],title=null;
          function short(x){return typeof x==="string"?x.slice(0,180):Number.isSafeInteger(x)?String(x):"未提供";}
          function count(x){return Array.isArray(x)?x.length:"未提供";}
          if(schema==="ig5-cff-state-report-v1"||schema==="ig5-cff-report-v1"){
            title="跨块状态与原图对照";rows.push(["原图", "全部块与边保留；状态写未删除"],["路线", "保存时核验 "+short(s.verifiedRoutes===undefined?s.verifiedConditions:s.verifiedRoutes)+"；仅报告注明的条件范围"],["竞争变量",short(count(s.competingVariables||s.stateDependencies&&s.stateDependencies.competingVariables))+"；唯一状态变量未确认"]);
            (s.routes||[]).slice(0,8).forEach(function(r){rows.push(["入口 "+short(r.predecessor)+" → "+short(r.dispatcher),short(r.destination)+" · "+short(r.status)+" · "+short(r.condition)]);});
          }else if(schema==="ig5-cff-specialize-report-v1"){
            title="上下文敏感残差 CFG (block, StateKey)";
            rows.push(["状态","只读残差展开（未改写库）· residualComplete="+String(s.residualComplete)],["折叠分支",short(s.foldedBranches)+" · 循环回边 "+short(s.backEdges)],["节点规模","原块 "+short(s.sourceBlocks)+" → 残差 "+short(s.specializedBlocks)]);
          }else if(schema==="ig5-vm-devirt-result-v1"||schema==="ig5-vm-ir-verification-v1"){
            title="VM IR 去虚拟化与差分验证（Dual-View）";
            rows.push(["后端",short(v.backend||v.workerBackend)],["校验向量",short(v.vectorsChecked)+"（严格含内存切片，universalProof=false）"],["状态",short(v.status||(v.allVectorsBitExact?"bit-exact-bounded":"unverified"))]);
            Object.keys(v.cSources||{}).slice(0,4).forEach(function(fn){rows.push(["C 预览 · "+fn,short(v.cSources[fn])]);});
          }else if(schema==="ig5-xdec-result-v1"||schema==="ig5-xdec-trace-decompile-v1"){
            title="xdec 只读 AArch64 / Mach-O 视图";
            rows.push(["动作",short(v.action)],["格式 / 架构",short(v.format||v.layout&&v.layout.format)+" / "+short(v.arch||v.layout&&v.layout.arch)],["入口寄存器披露",v.entryRegAssumptions?short(v.entryRegAssumptions.note):"无 Mach-O 隐式假设"]);
            if(v.code)rows.push(["反编译预览",short(v.code)]);
          }else if(schema==="ig5-small-vm-check-v1"||schema==="ig5-vm-instance-comparison-v1"){
            title="VM 实例与有限合同";(v.identities||[]).slice(0,8).forEach(function(i,n){rows.push(["实例 "+n,i.complete?short(i.id):"未知："+(i.missing||[]).join("、")]);});
            (v.pairs||[]).slice(0,8).forEach(function(p){rows.push(["比较 "+p.a+" / "+p.b,short(p.status)+" · "+(p.differences||[]).join("、")]);});
            (v.checks||[]).slice(0,8).forEach(function(c){rows.push(["有限检查 "+short(c.index),short(c.status)+" · "+short(c.cases)+" 组 · HALT初始结果敏感："+(c.initialResultSensitivity===true?"是":c.initialResultSensitivity===false?"否":"未知")]);});
          }else if(/bitvector|bv-provider|candidate/.test(schema)){
            title="原式与候选验证";rows.push(["保存状态",short(v.status||v.provider&&v.provider.result&&v.provider.result.status)],["候选身份",short(v.providerId||v.provider&&v.provider.identity&&v.provider.identity.id||v.version)],["原式节点",short(v.original&&count(v.original.nodes))],["候选节点",short(v.candidate&&count(v.candidate.nodes)||v.provider&&v.provider.result&&v.provider.result.candidate&&count(v.provider.result.candidate.nodes))],["验证范围","纯位向量与明确前提；不代表CPU或整个函数"],["来源",short(v.sourceRef&&v.sourceRef.id||v.contractRef&&v.contractRef.id)]);
          }else if(schema==="ig5-applicability-receipt-v1"||schema==="ig5-experiment-shadow-v1"){
            title="建议与适用条件";rows.push(["方法",short(v.methodId)],["保存状态",short(v.status)]);Object.keys(v.predicates||{}).slice(0,16).forEach(function(k){rows.push([k,short(v.predicates[k].value)+" · "+short(v.predicates[k].reason)]);});
          }
          if(!title)return null;
          return el("section",{className:"ig5-card","aria-label":"融合研究结果"},el("b",null,title),el("p",{className:"ig5-card-sub",role:"status"},"已保存的历史摘要；当前任务、合同、数据库与实现尚未重绑。此页只读，不执行实验。"),
            report.responseTruncated||report.fusion&&report.fusion.responseTruncated?el("p",{className:"ig5-card-sub"},"预览有省略；缺失项保持未知，完整字段须按报告引用回读。 "):null,
            el("table",{className:"ig5-table"},el("thead",null,el("tr",null,el("th",null,"项目"),el("th",null,"保存时结果与边界"))),el("tbody",null,rows.map(function(r,n){return el("tr",{key:n},el("td",null,r[0]),el("td",{style:{overflowWrap:"anywhere"}},r[1]));}))),
            el("p",{className:"ig5-card-sub"},"来源报告："+short(report.id)+"；native / 整函数 / VM角色 / 业务验收均未由此升级。"));
        }
        function AnalysisEvidence(props) {
          var report = props.report, value = report.value || {}, inference = value.inference, recovery = value.recovery;
          var candidates = (inference || recovery || {}).candidates || [];
          var draftPair = react.useState(null), draft = draftPair[0], setDraft = draftPair[1];
          var noticePair = react.useState(""), notice = noticePair[0], setNotice = noticePair[1];
          var visibleDraft = draft && draft.id === report.id ? draft.text : "";
          function reuse(candidate) { try { setDraft({ id: report.id, text: analysisReuseDraft(report, candidate, recovery ? "crypto" : "protocol") }); setNotice("已生成复用草稿；评分和边界证据仍需核对，尚未执行。"); } catch (e) { setNotice(String(e.message || e)); setDraft(null); } }
          var previews = [];
          if (typeof value.previewHex === "string") previews.push({ name: "输入", hex: value.previewHex });
          (value.frames || []).slice(0, 8).forEach(function (frame, index) { if (typeof frame.previewHex === "string") previews.push({ name: "帧 " + index + " · 偏移 " + (frame.offset || 0), hex: frame.previewHex }); });
          function hexRows(hex) { var bytes = (hex.slice(0, 512).match(/../g) || []), rows = []; for (var at = 0; at < bytes.length; at += 16) rows.push(at.toString(16).padStart(4, "0") + "  " + bytes.slice(at, at + 16).join(" ")); return rows.join("\n"); }
          var state = value.state, stateSummary = null;
          if (state && typeof state === "object" && !Array.isArray(state)) {
            var stateText = function (item) { return typeof item === "string" ? item.slice(0, 256) : "未提供"; };
            var stateCount = function (item) { return Number.isSafeInteger(item) && item >= 0 && !Object.is(item, -0) ? String(item) : "未提供"; };
            var coverage = state.coverage || {}, holdout = state.holdout || {}, ambiguity = state.ambiguity || {};
            stateSummary = el("section", { "aria-label": "协议状态结论摘要" },
              el("p", null, "状态：" + stateText(state.status) + " · 方法：" + stateText(state.method)),
              el("p", null, "训练轨迹：" + stateCount(coverage.trainingTraces) + " · 纳入：" + stateCount(coverage.includedTraces) + " · 排除：" + stateCount(coverage.excludedTraces) + " · 已观察事件：" + stateCount(coverage.observedEvents)),
              el("p", null, "验证：接受 " + stateCount(holdout.accepted) + " · 拒绝 " + stateCount(holdout.rejected) + " · 未知 " + stateCount(holdout.unknown) + " · 模型：" + stateText(holdout.model)),
              el("p", { className: "ig5-card-sub ig5-mono" }, "来源模型报告：" + stateText(state.sourceResultId) + " · 选定模型：" + stateText(state.selectedModel)),
              el("p", { className: "ig5-card-sub" }, "合并假设：" + (ambiguity.mergeHypothesis === true ? "有" : ambiguity.mergeHypothesis === false ? "无" : "未提供") + "。接受／拒绝只针对观察模型，未知项仍需补充证据；不能据此还原隐藏服务器状态或证明协议完整。"),
              report.responseTruncated === true ? el("p", { className: "ig5-card-sub" }, "当前报告预览已截断；缺失字段显示为未提供，请按报告 ID 读取完整字段。") : null);
          }
          return el("div", { className: "ig5-card" },
            el(FusionEvidence,{report:report}),
            el("div", { className: "ig5-card-title-text" }, stateSummary ? "协议状态观察与验证" : "候选、验证与字节证据"),
            stateSummary,
            inference && inference.coverage ? el("p", { className: "ig5-card-sub", role: "status" }, "分析覆盖: " + inference.coverage.status + " · 已分析 " + inference.coverage.analyzedGroups + " / " + inference.coverage.eligibleGroups + " 组 · 跳过 " + inference.coverage.skippedGroups + (inference.coverage.previewTruncated ? " · 预览另有省略" : "")) : null,
            candidates.length ? el("div", { style: { overflowX: "auto" } }, el("table", { className: "ig5-table" },
              el("thead", null, el("tr", null, ["候选", "评分", "验证", "复用"].map(function (label) { return el("th", { key: label }, label); }))),
              el("tbody", null, candidates.slice(0, 8).map(function (candidate, index) { return el("tr", { key: candidate.id || index },
                el("td", null, candidate.kind || candidate.framing && candidate.framing.type || "未知"),
                el("td", { className: "ig5-mono" }, String(candidate.score === undefined ? "—" : candidate.score)),
                el("td", null, candidate.validation && candidate.validation.status || candidate.verification || candidate.status || "未验证"),
                el("td", null, el("button", { className: "ig5-btn", onClick: function () { reuse(candidate); } }, "生成复用草稿"))); })))) : null,
            candidates.length > 8 ? el("p", { className: "ig5-card-sub" }, "此表预览前 8 个候选；完整候选保存在报告中。") : null,
            previews.map(function (preview, index) { return el("div", { key: index }, el("b", null, preview.name + " · 前 256 字节"), el("pre", { className: "ig5-code" }, hexRows(preview.hex))); }),
            el("p", { className: "ig5-card-sub" }, "评分用于比较假设，不是正确概率；字段关系和标签序列不证明协议语义。密钥字节不在此展开。"),
            report.id ? el("button", { className: "ig5-btn", onClick: function () { setDraft({ id: report.id, text: "调用 ig5_profile，核对后管理报告历史：\n" + JSON.stringify({ history: { action: props.archived ? "restore" : "archive", ids: [report.id] } }, null, 2) }); setNotice("已生成可恢复的历史管理草稿，尚未执行。"); } }, props.archived ? "生成恢复报告草稿" : "生成归档报告草稿") : null,
            visibleDraft ? el("div", null, el("textarea", { className: "ig5-textarea ig5-mono", "aria-label": "证据复用草稿", value: visibleDraft, onChange: function (e) { setDraft({ id: report.id, text: e.target.value }); } }), el("button", { className: "ig5-btn", onClick: function () { try { var actions = props.inputActions; if (!actions || typeof actions.captureInsertion !== "function" || typeof actions.insertText !== "function") { setNotice("请复制草稿到会话，核对后发送。"); return; } var span = actions.captureInsertion(); if (actions.insertText("\n" + visibleDraft + "\n", span)) { if (typeof actions.persistDraft === "function") actions.persistDraft(); setNotice("已插入草稿，尚未发送或执行。"); } else setNotice("编辑器内容已变化，请重新插入。"); } catch (e) { setNotice(String(e.message || e)); } } }, "插入证据草稿（待发送）")) : null,
            notice ? el("p", { className: "ig5-card-sub", role: "status" }, notice) : null);
        }

        function Ig5AnalysisView(props) {
          var allPair = react.useState(true), all = allPair[0], setAll = allPair[1];
          var archivePair = react.useState(false), archived = archivePair[0], setArchived = archivePair[1];
          var refreshPair = react.useState(0), refresh = refreshPair[0], setRefresh = refreshPair[1];
          var listPair = react.useState({ items: [], loading: false }), list = listPair[0], setList = listPair[1];
          var selectedPair = react.useState(null), selected = selectedPair[0], setSelected = selectedPair[1];
          var resultPair = react.useState(null), result = resultPair[0], setResult = resultPair[1];
          var pagePair = react.useState({ scope: null, offset: 0 }), page = pagePair[0], setPage = pagePair[1];
          var scope = (all ? "all" : (props.engine || "reverse") + "\n" + normalizedTarget(props.target)) + "\n" + (archived ? "archived" : "active") + "\n" + JSON.stringify([props.target,props.engine,props.session&&readIdentityFields.map(function(k){return props.session[k];})]);
          var offset = page.scope === scope ? page.offset : 0, listScope = scope + "\n" + offset;
          var listGate = react.useRef(makeRequestGate()), resultGate = react.useRef(makeRequestGate()), currentScope = react.useRef(scope);
          var currentListScope = react.useRef(listScope);
          if (currentScope.current !== scope) { currentScope.current = scope; resultGate.current.next(); }
          if (currentListScope.current !== listScope) { currentListScope.current = listScope; listGate.current.next(); }
          var id = selected && selected.scope === scope ? selected.id : null;
          react.useEffect(function () {
            var ticket = listGate.current.next(); setList({ items: [], loading: true, scope: listScope });
            if (!all && !props.target) { setList({ items: [], scope: listScope, error: "请载入目标或选择全部数据结果。" }); return; }
            readData("analyses", all ? "" : props.target, { offset: offset, limit: 20, archived: archived }, all ? undefined : props.engine)
              .then(function (data) { if (listGate.current.isCurrent(ticket)) setList({ items: data.items || [], total: data.total, partial: data.partial, note: data.note, hasMore: data.hasMore === undefined ? offset + 20 < (data.total || 0) : data.hasMore, totalLowerBound: data.totalLowerBound, scope: listScope }); })
              .catch(function (e) { if (listGate.current.isCurrent(ticket)) setList({ items: [], scope: listScope, error: String(e.message || e) }); });
            return function () { listGate.current.next(); };
          }, [listScope, refresh]);
          react.useEffect(function () {
            if (!id) return;
            var ticket = resultGate.current.next(); setResult({ id: id, scope: scope, loading: true });
            readData("analysis_result", all ? "" : props.target, { id: id }, all ? undefined : props.engine)
              .then(function (data) { if (resultGate.current.isCurrent(ticket)) setResult({ id: id, scope: scope, data: data }); })
              .catch(function (e) { if (resultGate.current.isCurrent(ticket)) setResult({ id: id, scope: scope, error: String(e.message || e) }); });
            return function () { resultGate.current.next(); };
          }, [id, scope]);
          var rows = list.scope === listScope ? list.items : [], visible = result && result.id === id && result.scope === scope ? result : null;
          return el("div", null, el(AnalysisDraft, { target: props.target, engine: props.engine, inputActions: props.inputActions }),
            el("div", { className: "ig5-card" },
              el("div", { className: "ig5-card-title" }, el("b", null, "已保存的解密／协议证据"), el("button", { className: "ig5-btn", onClick: function () { setAll(!all); } }, all ? "全部数据结果" : "当前目标结果"), el("button", { className: "ig5-btn", onClick: function () { setArchived(!archived); } }, archived ? "已归档报告" : "活动报告"), el("button", { className: "ig5-btn", onClick: function () { setRefresh(refresh + 1); } }, "刷新分析结果")),
              list.scope === listScope && list.error ? el("p", { className: "ig5-error", role: "alert" }, list.error) : null,
              list.loading ? el("p", { role: "status" }, "读取结果索引…") : null,
              list.scope === listScope && list.partial ? el("p", { className: "ig5-card-sub", role: "status" }, "索引尚未完成；刷新继续构建。当前数量为已读取的下限，不能视为全部历史。") : null,
              rows.map(function (row) { return el("button", { key: row.id, className: "ig5-btn", style: { display: "block", width: "100%", textAlign: "left", marginBottom: 6 }, onClick: function () { setSelected({ scope: scope, id: row.id }); } }, row.kind + " · " + row.action + " · " + row.createdAt + (row.association && row.association.target ? " · " + basename(row.association.target) : " · 独立数据")); }),
              el("div", { className: "ig5-form-row" }, el("button", { className: "ig5-btn", disabled: offset === 0 || list.loading, onClick: function () { setPage({ scope: scope, offset: Math.max(0, offset - 20) }); } }, "上一页分析结果"), el("span", { className: "ig5-card-sub" }, "第 " + (Math.floor(offset / 20) + 1) + " 页 · " + (list.scope === listScope ? list.total == null ? "至少 " + (list.totalLowerBound || 0) : list.total : 0) + " 条"), el("button", { className: "ig5-btn", disabled: list.scope !== listScope || list.loading || !list.hasMore, onClick: function () { setPage({ scope: scope, offset: offset + 20 }); } }, "下一页分析结果")),
              !rows.length && !list.loading ? el("p", { className: "ig5-card-sub" }, "尚无记录。通过会话发送草稿后刷新；此页不会执行分析。") : null,
              visible && visible.error ? el("p", { className: "ig5-error", role: "alert" }, visible.error) : null,
              visible && visible.data ? el("div", null, visible.data.responseTruncated ? el("p", { className: "ig5-card-sub" }, "当前为有界摘要；使用 action=result、result_id 和 select 读取指定字段。") : null, el(AnalysisEvidence, { key: id, report: visible.data, archived: archived, inputActions: props.inputActions }), el("details", null, el("summary", null, "原始报告 JSON"), el("pre", { className: "ig5-code", style: { overflowX: "auto", whiteSpace: "pre-wrap", wordBreak: "break-word" } }, JSON.stringify(visible.data, null, 2)))) : null));
        }

        /* ── Tab 5: 补丁审计与回滚 (Patches & Undo) ── */
        function Ig5PatchesView(props) {
          var target = props.target;
          var engine = props.engine || "reverse", scopeKey = engine + "\n" + target;
          var approvalsPair = react.useState({ list: [], loading: false, total: 0, target: null, error: null });
          var approvals = approvalsPair[0];
          var setApprovals = approvalsPair[1];
          var pagePair = react.useState({ offset: 0, refresh: 0, cursor: null, history: [] }), page = pagePair[0], setPage = pagePair[1];
          var patchNoticePair = react.useState(null), patchNotice = patchNoticePair[0], setPatchNotice = patchNoticePair[1];
          var diffOutPair = react.useState(null), diffOut = diffOutPair[0], setDiffOut = diffOutPair[1];
          var patchBusyPair = react.useState(false), patchBusy = patchBusyPair[0], setPatchBusy = patchBusyPair[1];
          var patchEaPair = react.useState(""), patchEa = patchEaPair[0], setPatchEa = patchEaPair[1];
          var patchHexPair = react.useState(""), patchHex = patchHexPair[0], setPatchHex = patchHexPair[1];
          var patchExpPair = react.useState(""), patchExp = patchExpPair[0], setPatchExp = patchExpPair[1];
          var auditGate = react.useRef(makeRequestGate()), auditTarget = react.useRef(scopeKey);
          if (auditTarget.current !== scopeKey) { auditTarget.current = scopeKey; auditGate.current.next(); }
          react.useEffect(function () { setPage(function (s) { return { offset: 0, refresh: s.refresh, cursor: null, history: [] }; }); setPatchNotice(null); setDiffOut(null); setPatchEa(""); setPatchHex(""); setPatchExp(""); }, [target, engine]);

          react.useEffect(function () {
            var ticket = auditGate.current.next();
            if (!target) { setApprovals({ list: [], total: 0, loading: false, target: null, error: null }); return; }
            setApprovals(function (s) { return Object.assign({}, s, { loading: true, error: null }); });
            readData("approvals", target, { offset: page.offset, limit: 20, cursor: page.cursor || undefined }, engine).then(function (data) {
              if (!auditGate.current.isCurrent(ticket)) return;
              var legacy = Array.isArray(data);
              var records = (legacy ? data : (data.rows || [])).map(normalizeAudit).filter(function (r) { return normalizedTarget(r.target) === normalizedTarget(target) && r.engine === engine; });
              var total = legacy ? records.length : data.total == null ? null : Number(data.total);
              setApprovals({ list: legacy ? records.slice(page.offset, page.offset + 20) : records, total: total, totalLowerBound: data.totalLowerBound, hasMore: data.hasMore === undefined ? page.offset + 20 < total : data.hasMore, nextCursor: data.nextCursor, partial: data.partial, issues: data.issues, loading: false, target: target, engine: engine, error: null });
            }).catch(function (e) { if (auditGate.current.isCurrent(ticket)) setApprovals({ list: [], total: 0, loading: false, target: target, error: String(e.message || e) }); });
            return function () { auditGate.current.next(); };
          }, [target, engine, page.offset, page.cursor, page.refresh]);
          var records = approvals.target === target && approvals.engine === engine ? approvals.list : [];

          return el(
            "div",
            null,
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "⚡ 写操作与补丁审计时间线"),
                el("button", { className: "ig5-btn", disabled: !target || approvals.loading, onClick: function () { setPage(function (s) { return { offset: 0, cursor: null, history: [], refresh: s.refresh + 1 }; }); } }, "刷新记录"),
                el("button", {
                  className: "ig5-btn ig5-btn-primary",
                  disabled: !target || patchBusy,
                  onClick: function () {
                    setPatchBusy(true);
                    setPatchNotice({ kind: "busy", text: "⚡ 正在导出当前目标的补丁差异与交付摘要 (ig5_export_diff)…" });
                    runWorkbenchAction("ig5_export_diff", { target: target, engine: engine })
                      .then(function (res) {
                        setPatchBusy(false);
                        setDiffOut(res);
                        setPatchNotice({ kind: "ok", text: "✓ 补丁交付物已成功导出" });
                      })
                      .catch(function (err) {
                        setPatchBusy(false);
                        setPatchNotice({ kind: "err", text: "导出失败: " + String(err.message || err) });
                      });
                  }
                }, "⚡ 导出补丁交付物 (Export Diff)")
              ),
              patchNotice ? el("div", { role: "status", className: "ig5-toast-banner " + (patchNotice.kind === "err" ? "err" : patchNotice.kind === "ok" ? "ok" : "") }, patchNotice.text) : null,
              diffOut ? el("details", { open: true, style: { marginBottom: 10 } },
                el("summary", { className: "ig5-card-sub" }, "📦 补丁交付输出 (Export Diff Result)"),
                el("pre", { className: "ig5-code-box ig5-mono", style: { maxHeight: 240 } }, JSON.stringify(diffOut, null, 2).slice(0, 32000))
              ) : null,
              el("p", { className: "ig5-card-sub ig5-mono" }, target ? "当前目标: " + target : "请先选择目标。"),
              approvals.loading ? el("p", { role: "status", className: "ig5-card-sub" }, "正在读取审计记录…") : null,
              approvals.error ? el("p", { className: "ig5-error", role: "alert" }, approvals.error) : null,
              approvals.partial || approvals.issues && approvals.issues.length ? el("p", { className: "ig5-card-sub", role: "status" }, "当前为有界审计视图；部分记录未扫描或格式损坏，请继续分页并检查原始日志。") : null,
              records.map(function (item, idx) {
                return el(
                  "div",
                  { key: idx, style: { background: "var(--dsw-alias-bg-layer-2)", border: "1px solid var(--dsw-alias-border-l1)", borderRadius: 6, padding: "8px 12px", marginBottom: 8 } },
                  el(
                    "div",
                    { style: { display: "flex", justifyContent: "space-between", marginBottom: 4 } },
                    el("span", { className: "ig5-mono", style: { color: "var(--dsw-alias-brand-primary)", fontWeight: 600 } }, item.tool),
                    el("span", { className: "ig5-mono ig5-card-sub" }, item.time || "时间未记录")
                  ),
                  el("span", { className: "ig5-chip " + (item.isError ? "write" : "read") }, item.isError ? "执行错误" : "执行记录"),
                  el("div", { className: "ig5-mono", style: { fontSize: 12, marginBottom: 4 } },
                    "目标地址: " + (item.ea || "-") + " · 文件偏移: " + (item.fileOffset === undefined || item.fileOffset === null ? "-" : String(item.fileOffset))
                  ),
                  item.detail ? el("p", { className: item.isError ? "ig5-error" : "ig5-card-sub" }, item.detail) : null,
                  item.before !== undefined && item.after !== undefined
                    ? el(
                        "div",
                        { className: "ig5-mono", style: { fontSize: 11, background: "var(--dsw-alias-bg-layer-3)", padding: "4px 8px", borderRadius: 4, display: "flex", gap: 12 } },
                        el("span", { style: { color: "var(--dsw-alias-state-error-primary)", overflowWrap: "anywhere" } }, "- " + String(item.before)),
                        el("span", { style: { color: "var(--dsw-alias-state-success-primary)", overflowWrap: "anywhere" } }, "+ " + String(item.after))
                      )
                    : null
                );
              }),
              !records.length && !approvals.loading && !approvals.error ? el("div", { className: "ig5-card-sub" }, "当前目标暂无写操作记录。") : null,
              el("div", { className: "ig5-form-row", style: { justifyContent: "space-between" } },
                el("span", { className: "ig5-card-sub" }, (approvals.total == null ? "已读取至少 " + (approvals.totalLowerBound || 0) : "共 " + approvals.total) + " 条 · 第 " + (page.history.length + 1) + " 页"),
                el("div", { className: "ig5-form-row" },
                  el("button", { className: "ig5-btn", disabled: !page.history.length || approvals.loading, onClick: function () { setPage(function (s) { var previous = s.history[s.history.length - 1]; return Object.assign({}, s, previous, { history: s.history.slice(0, -1) }); }); } }, "上一页"),
                  el("button", { className: "ig5-btn", disabled: !approvals.hasMore || approvals.loading, onClick: function () { setPage(function (s) { return Object.assign({}, s, { offset: s.offset + (approvals.nextCursor ? records.length : 20), cursor: approvals.nextCursor || null, history: s.history.concat([{ offset: s.offset, cursor: s.cursor }]) }); }); } }, "下一页")))
            ),
            el(
              "div",
              { className: "ig5-card" },
              el("div", { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "⚡ 字节补丁工作台 (ig5_patch_bytes)"),
                el("span", { className: "ig5-chip success ig5-mono" }, "原字节预检")
              ),
              el("p", { className: "ig5-card-sub" }, "直接写入数据库字节补丁并自动记录审计日志（仅修改独立逆向数据库，不污染原始磁盘文件；可通过上方 Export Diff 导出补丁副本或下方 Undo 一键回滚）。"),
              el("div", { className: "ig5-form-row" },
                el("input", { className: "ig5-input ig5-mono", style: { width: 145 }, "aria-label": "补丁目标地址", placeholder: "EA (如 0x140001000)", value: patchEa, onChange: function (e) { setPatchEa(e.target.value); } }),
                el("input", { className: "ig5-input ig5-mono", style: { flex: 1, minWidth: 160 }, "aria-label": "新十六进制字节", placeholder: "新字节 Hex (如 90 90 或 b801000000c3)", value: patchHex, onChange: function (e) { setPatchHex(e.target.value); } }),
                el("input", { className: "ig5-input ig5-mono", style: { width: 170 }, "aria-label": "预期原字节校验", placeholder: "可选原字节预检 (Expected)", value: patchExp, onChange: function (e) { setPatchExp(e.target.value); } }),
                el("button", {
                  className: "ig5-btn ig5-btn-primary",
                  disabled: !target || patchBusy || !patchEa.trim() || !patchHex.trim(),
                  onClick: function () {
                    setPatchBusy(true);
                    setPatchNotice({ kind: "busy", text: "⚡ 正在请求写入字节补丁 @ " + patchEa.trim() + "…" });
                    var pArgs = { target: target, engine: engine, ea: patchEa.trim(), hex: patchHex.trim() };
                    if (patchExp.trim()) pArgs.expected = patchExp.trim();
                    runWorkbenchAction("ig5_patch_bytes", pArgs)
                      .then(function () {
                        setPatchBusy(false);
                        setPatchNotice({ kind: "ok", text: "✓ 字节补丁已写入 (" + patchEa.trim() + ")" });
                        setPage(function (s) { return { offset: 0, cursor: null, history: [], refresh: s.refresh + 1 }; });
                        if (typeof props.onRefreshFeed === "function") props.onRefreshFeed();
                      })
                      .catch(function (err) {
                        setPatchBusy(false);
                        setPatchNotice({ kind: "err", text: "补丁写入失败: " + String(err.message || err) });
                      });
                  }
                }, "⚡ 一键写入补丁")
              )
            ),
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "↩ 自管操作日志与逐级回滚 (Undo Controller)")
              ),
              el("p", { className: "ig5-card-sub", style: { marginBottom: 12 } },
                "可回滚范围由当前引擎的操作日志决定。重命名、字节补丁和注释可逐步撤销；类型与结构体修改请先核对后端返回的 Undo 和持久化状态。"
              ),
              el("button", {
                className: "ig5-btn ig5-btn-primary",
                disabled: !target || patchBusy,
                onClick: function () {
                  setPatchBusy(true);
                  setPatchNotice({ kind: "busy", text: "↩ 正在撤销上一步操作 (ig5_undo)…" });
                  runWorkbenchAction("ig5_undo", { target: target, engine: engine })
                    .then(function () {
                      setPatchBusy(false);
                      setPatchNotice({ kind: "ok", text: "✓ 已撤销上一步修改并更新审计记录" });
                      setPage(function (s) { return { offset: 0, cursor: null, history: [], refresh: s.refresh + 1 }; });
                      if (typeof props.onRefreshFeed === "function") props.onRefreshFeed();
                    })
                    .catch(function (err) {
                      setPatchBusy(false);
                      setPatchNotice({ kind: "err", text: "回滚失败: " + String(err.message || err) });
                    });
                }
                }, "↩ 立即撤销上一步修改 (ig5_undo)")
            )
          );
        }

        /* ── Tab 6: 工具能力目录与会话协同 (Tool Matrix) ── */
        function Ig5ToolsMatrixView(props) {
          var dash = props.dash;
          var approval = workbenchApproval(props.feed && props.feed.config);
          var readTools = [
            "ig5_doctor", "ig5_open", "ig5_status", "ig5_funcs", "ig5_strings",
            "ig5_decompile", "ig5_xrefs", "ig5_calls", "ig5_bytes", "ig5_search",
            "ig5_listing", "ig5_scan", "ig5_export_diff", "ig5_cfg", "ig5_slice", "ig5_fingerprint",
            "ig5_stack", "ig5_switches", "ig5_vtables", "ig5_microcode", "ig5_bindiff", "ig5_ir",
            "ig5_crypto", "ig5_protocol", "ig5_package", "ig5_capture", "ig5_workspace", "ig5_recovery"
          ];
          var writeTools = [
            "ig5_rename", "ig5_patch_bytes", "ig5_comment", "ig5_analyze",
            "ig5_set_type", "ig5_undo", "ig5_run_idapython", "ig5_dbg", "ig5_struct",
            "ig5_switch_repair", "ig5_emulate", "ig5_sync", "ig5_capture_control", "ig5_app_observe"
          ];
          var metaTools = ["ig5_close", "ig5_profile"];
          var totalTools = readTools.length + writeTools.length + metaTools.length;

          return el(
            "div",
            null,
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🤖 模型协同与会话投影 (Session Projection)")
              ),
              el(
                "div",
                { className: "ig5-stats-grid" },
                el("div", { className: "ig5-stat" },
                  el("span", { className: "ig5-stat-label" }, "累计工具调用"),
                  el("b", { className: "ig5-stat-value ig5-mono" }, String((dash && dash.calls) || 0) + " 次")
                ),
                el("div", { className: "ig5-stat" },
                  el("span", { className: "ig5-stat-label" }, "异常/拦截计数"),
                  el("b", { className: "ig5-stat-value ig5-mono", style: { color: (dash && dash.errors) ? "var(--dsw-alias-state-error-primary)" : "var(--dsw-alias-state-success-primary)" } }, String((dash && dash.errors) || 0) + " 次")
                ),
                el("div", { className: "ig5-stat" },
                  el("span", { className: "ig5-stat-label" }, "最近执行操作"),
                  el("b", { className: "ig5-stat-value ig5-mono" }, String((dash && dash.last) || "空闲"))
                )
              )
            ),
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🧰 无限五代工具能力目录"),
                el("span", { className: "ig5-chip read ig5-mono" }, totalTools + " Tools · 完整目录")
              ),
              el("p", { className: "ig5-card-sub" }, "工具注册遵循宿主配置：core 默认提供 8 个入口，full 提供完整工具面。目录数量不代表当前会话已注册数量；请以 ig5_profile 返回的实际工具列表为准。"),
              el("p", { className: "ig5-card-sub" }, "默认 Reverse 内置核心与随包 Ghidra / x64dbg 提供静态分析与调试。五代核心已提供独立文件加载、原生 IR/CFG、RTTI 与真实 C 反编译；使用 ig5_ir level=kernel 无需启动 Java 或商业引擎，action=decompile 选择 C 输出。原生解码与反编译保留开源 Ghidra 核心来源。跳转表读取、修复与虚表分析也支持 Ghidra。ig5_microcode 返回实际 IG5/Ghidra IR 与优化记录；ig5_run_idapython 提供有界兼容 API，支持范围见返回结果。ig5_sync 需要两个静态数据库，Reverse 与 Ghidra 会话分别持有独立数据库。实际支持以当前后端 capabilities 为准。"),
              el(
                "div",
                { style: { marginBottom: 12 } },
                el("div", { style: { fontSize: 12, fontWeight: 600, color: "var(--dsw-alias-brand-primary)", marginBottom: 6 } }, "只读侦测域 (" + readTools.length + " 工具 · 包含 CFG、切片与指纹识别):"),
                readTools.map(function (t) { return el("span", { key: t, className: "ig5-chip read ig5-mono", style: { margin: 2 } }, t); })
              ),
              el(
                "div",
                { style: { marginBottom: 12 } },
                el("div", { style: { fontSize: 12, fontWeight: 600, marginBottom: 6 } }, "修改与动态执行 (" + writeTools.length + " 工具) · " + approval.label + " · " + approval.detail),
                writeTools.map(function (t) { return el("span", { key: t, className: "ig5-chip write ig5-mono", style: { margin: 2 } }, t); })
              ),
              el(
                "div",
                null,
                el("div", { style: { fontSize: 12, fontWeight: 600, color: "var(--dsw-alias-label-secondary)", marginBottom: 6 } }, "生命周期与配置 (" + metaTools.length + " 工具):"),
                metaTools.map(function (t) { return el("span", { key: t, className: "ig5-chip ig5-mono", style: { margin: 2 } }, t); })
              )
            ),
            el(
              "div",
              { className: "ig5-card" },
              el(
                "div",
                { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "💡 高阶逆向操作指令指引")
              ),
              el(
                "ul",
                { style: { margin: 0, paddingLeft: 18, fontSize: 12, lineHeight: 1.8, color: "var(--dsw-alias-label-secondary)" } },
                el("li", null, "结构体建模: 「根据 a1 的偏移访问，用 ig5_struct action=define 定义 struct Packet { ... } 并应用到该变量」"),
                el("li", null, "控制流分析: 「用 ig5_cfg 提取 main 函数的控制流图并输出 Mermaid 流程图」"),
                el("li", null, "变量焦点行: 「用 ig5_slice 查看函数 0x... 中匹配变量 key 的伪代码行」；这不代表完整数据流分析。"),
                el("li", null, "库函数过滤: 「用 ig5_fingerprint 识别标准库，然后在 ig5_funcs 中开启 user_only 排除噪音」")
              )
            )
          );
        }

        /* ── v1.6.0 旗舰模块: 智能脱壳与容器解包中心 (Unipacker + Scylla + PyInstaller/ASAR/.NET) ── */
        function Ig5UnpackView(props) {
          var customPathPair = react.useState(props.target || ""), customPath = customPathPair[0], setCustomPath = customPathPair[1];
          var busyPair = react.useState(false), busy = busyPair[0], setBusy = busyPair[1];
          var noticePair = react.useState(null), notice = noticePair[0], setNotice = noticePair[1];
          var autoResPair = react.useState(null), autoRes = autoResPair[0], setAutoRes = autoResPair[1];
          var pkgResPair = react.useState(null), pkgRes = pkgResPair[0], setPkgRes = pkgResPair[1];
          react.useEffect(function () {
            if (props.target && !customPath) setCustomPath(props.target);
          }, [props.target]);

          var effTarget = String(customPath || props.target || "").trim();

          function triggerUnicornUnpack() {
            if (!effTarget || busy) return;
            setBusy(true);
            setNotice({ kind: "busy", text: "🔓 正在启动 Unicorn W->X 通用仿真脱壳 + Scylla 导入表重建 (" + basename(effTarget) + ")…" });
            runWorkbenchAction("ig5_emulate", { mode: "auto_unpack", target: effTarget, max_instructions: 2500000, timeout_ms: 15000 })
              .then(function (res) {
                setBusy(false);
                setAutoRes(res);
                if (res && res.ok) {
                  setNotice({ kind: "ok", text: "✓ 脱壳重建成功！OEP: " + (res.oepVa || res.oepRva || "已捕获") + " · 重建导入函数: " + (res.reconstructedImportsCount || 0) + " 个" });
                } else {
                  setNotice({ kind: "err", text: "仿真脱壳未捕获完整 OEP：" + ((res && res.reason) || "请切换至动态调试 x64dbg + ScyllaHide 转储") });
                }
              })
              .catch(function (err) {
                setBusy(false);
                setNotice({ kind: "err", text: "脱壳执行异常: " + String(err.message || err) });
              });
          }

          function triggerContainerUnpack() {
            if (!effTarget || busy) return;
            setBusy(true);
            setNotice({ kind: "busy", text: "📦 正在执行零执行静态容器解包 (PyInstaller / Electron ASAR / .NET Bundle / 固件)…" });
            runWorkbenchAction("ig5_package", { action: "unpack", input: { path: effTarget } })
              .then(function (res) {
                setBusy(false);
                setPkgRes(res);
                var val = (res && res.value) || res || {};
                var ext = val.extraction || {};
                setNotice({ kind: "ok", text: "✓ 容器静态解包完成！共提取 " + (ext.files || 0) + " 个文件 (" + (ext.bytes || 0) + " 字节)" });
              })
              .catch(function (err) {
                setBusy(false);
                setNotice({ kind: "err", text: "容器解包失败: " + String(err.message || err) });
              });
          }

          function openUnpackedOutput(outFile) {
            if (!outFile || busy) return;
            setBusy(true);
            setNotice({ kind: "busy", text: "🚀 正在将脱壳产物载入静态分析引擎 (" + basename(outFile) + ")…" });
            runWorkbenchAction("ig5_open", { path: outFile, engine: props.engine || "reverse" })
              .then(function () {
                setBusy(false);
                setNotice({ kind: "ok", text: "✓ 已打开脱壳产物 " + basename(outFile) + "，正在跳转函数分析视图…" });
                if (typeof props.onRefreshFeed === "function") props.onRefreshFeed();
                if (typeof props.onSwitchTab === "function") props.onSwitchTab("funcs");
              })
              .catch(function (err) {
                setBusy(false);
                setNotice({ kind: "err", text: "载入脱壳产物失败: " + String(err.message || err) });
              });
          }

          var beforeP = autoRes && autoRes.beforePacking || {};
          var afterP = autoRes && autoRes.afterPacking || {};
          var recImps = (autoRes && Array.isArray(autoRes.reconstructedImports)) ? autoRes.reconstructedImports : [];
          var pkgVal = (pkgRes && pkgRes.value) || pkgRes || null;
          var pkgExt = pkgVal && pkgVal.extraction || null;

          return el("div", null,
            el("div", { className: "ig5-card ig5-overview-hero" },
              el("div", { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🔓 多引擎智能脱壳与容器解包中心 (Unpack Studio)"),
                el("span", { className: "ig5-chip success ig5-mono" }, "Unipacker W->X · PE-sieve · Scylla IAT · PyInstaller · ASAR · .NET")
              ),
              el("p", { className: "ig5-card-sub" }, "融合开源界核心脱壳架构：1) 针对加壳/魔改头 PE（UPX / 魔改 UPX / ASPack / MPRESS / NSPack / 自修改 XOR-LZMA 壳）采用隔离 Unicorn CPU 仿真追踪 W->X 跨段跳向 OEP，自动对齐节表并按 Scylla 算法重建 .ig5iat 导入表（零宿主机原生执行风险）；2) 针对打包容器（PyInstaller EXE 自动补齐 PEP-552 .pyc 头、Electron ASAR、.NET 单文件 Bundle、固件镜像）提供纯静态一键提取；3) 针对 VMP 3.9+ / Themida / Safengine 强虚拟化壳支持一键跳转 x64dbg + ScyllaHide 反反调试内存转储重建。"),
              el("div", { className: "ig5-form-row" },
                el("input", {
                  className: "ig5-input ig5-mono",
                  style: { flex: "1 1 320px" },
                  "aria-label": "待脱壳或解包目标路径",
                  placeholder: "输入加壳 EXE/DLL、魔改 UPX、PyInstaller EXE、app.asar、.NET 单文件或固件绝对路径…",
                  value: customPath,
                  onChange: function (e) { setCustomPath(e.target.value); }
                }),
                el("button", {
                  className: "ig5-btn ig5-btn-primary",
                  disabled: busy || !effTarget,
                  onClick: triggerUnicornUnpack
                }, busy ? "正在执行…" : "⚡ 一键通用脱壳 + IAT 重建 (PE)"),
                el("button", {
                  className: "ig5-btn",
                  disabled: busy || !effTarget,
                  onClick: triggerContainerUnpack
                }, "📦 静态容器解包 (PyInstaller / ASAR / .NET / 固件)"),
                typeof props.onSwitchTab === "function" ? el("button", {
                  className: "ig5-btn",
                  onClick: function () { props.onSwitchTab("runtime"); }
                }, "🛡️ 强壳 x64dbg + ScyllaHide 动调转储 ->") : null
              ),
              notice ? el("div", { role: "status", className: "ig5-toast-banner " + (notice.kind === "err" ? "err" : notice.kind === "ok" ? "ok" : "") }, notice.text) : null
            ),
            autoRes ? el("div", { className: "ig5-card" },
              el("div", { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "🎯 PE 脱壳与导入表重建报告 (" + (autoRes.method || "unicorn") + ")"),
                autoRes.outputPath ? el("button", {
                  className: "ig5-btn ig5-btn-primary",
                  disabled: busy,
                  onClick: function () { openUnpackedOutput(autoRes.outputPath); }
                }, "🚀 一键载入脱壳产物到静态工作台") : null
              ),
              el("div", { className: "ig5-stats-grid", style: { marginBottom: 12 } },
                el("div", { className: "ig5-stat" },
                  el("span", { className: "ig5-stat-label" }, "原始入口特征 (DiE EP)"),
                  el("b", { className: "ig5-stat-value ig5-mono" }, (autoRes.epSignatures && autoRes.epSignatures[0] && autoRes.epSignatures[0].name) || (beforeP.identified && beforeP.identified[0] && beforeP.identified[0].name) || (beforeP.status || "未知壳")),
                  el("span", { className: "ig5-stat-sub" }, "脱壳前评分: " + (beforeP.score == null ? "—" : beforeP.score))
                ),
                el("div", { className: "ig5-stat" },
                  el("span", { className: "ig5-stat-label" }, "捕获原始入口点 (OEP)"),
                  el("b", { className: "ig5-stat-value ig5-mono", style: { color: "var(--dsw-alias-state-success-primary)" } }, autoRes.oepVa || autoRes.oepRva || "未触发"),
                  el("span", { className: "ig5-stat-sub" }, autoRes.oepReason || ("执行 " + (autoRes.instructionsExecuted || 0) + " 条指令"))
                ),
                el("div", { className: "ig5-stat" },
                  el("span", { className: "ig5-stat-label" }, "Scylla 导入表恢复"),
                  el("b", { className: "ig5-stat-value ig5-mono", style: { color: "var(--dsw-alias-brand-primary)" } }, String(autoRes.reconstructedImportsCount || 0) + " 个 API"),
                  el("span", { className: "ig5-stat-sub" }, "原导入 " + (beforeP.importsCount || 0) + " -> 现导入 " + (afterP.importsCount || autoRes.reconstructedImportsCount || 0))
                ),
                el("div", { className: "ig5-stat" },
                  el("span", { className: "ig5-stat-label" }, "脱壳后评估 (After)"),
                  el("b", { className: "ig5-stat-value ig5-mono" }, (afterP.status || "—") + (afterP.score != null ? " (" + afterP.score + "分)" : "")),
                  el("span", { className: "ig5-stat-sub" }, autoRes.outputBytes ? (autoRes.outputBytes + " 字节") : "无产物")
                )
              ),
              autoRes.outputPath ? el("p", { className: "ig5-mono ig5-card-sub" }, "输出文件: " + autoRes.outputPath + " · SHA-256: " + (autoRes.outputSha256 || "")) : null,
              recImps.length ? el("div", { className: "ig5-table-wrap", style: { maxHeight: 220, marginTop: 8 } },
                el("table", { className: "ig5-table ig5-mono" },
                  el("thead", null, el("tr", null, el("th", null, "IAT RVA"), el("th", null, "所属模块 (DLL)"), el("th", null, "恢复导出函数 (API)"))),
                  el("tbody", null, recImps.slice(0, 64).map(function (imp, i) {
                    return el("tr", { key: i },
                      el("td", { style: { color: "var(--dsw-alias-brand-primary)" } }, imp.iatRva),
                      el("td", null, imp.dll),
                      el("td", { style: { color: "var(--dsw-alias-state-success-primary)", fontWeight: 600 } }, imp.api)
                    );
                  }))
                )
              ) : null
            ) : null,
            pkgVal ? el("div", { className: "ig5-card" },
              el("div", { className: "ig5-card-title" },
                el("span", { className: "ig5-card-title-text" }, "📦 静态容器解包结果"),
                pkgExt && pkgExt.root ? el("span", { className: "ig5-chip read ig5-mono" }, "提取 " + (pkgExt.files || 0) + " 项") : null
              ),
              pkgExt && pkgExt.root ? el("p", { className: "ig5-mono ig5-card-sub" }, "提取根目录: " + pkgExt.root) : null,
              el("pre", { className: "ig5-code-box ig5-mono", style: { maxHeight: 260 } }, JSON.stringify(pkgVal, null, 2).slice(0, 24000))
            ) : null
          );
        }

        /* ── 底部输入框徽章（仅在当前会话已使用或正在运行 IG5 时显示，避免非逆向会话视觉干扰 · #49） ── */
        function Ig5Badge(props) {
          useStyleOnce();
          var dash = useDash(props);
          var running = dash && dash.running;
          var calls = dash && Number(dash.calls) > 0 ? Number(dash.calls) : 0;
          var errors = dash && Number(dash.errors) > 0 ? Number(dash.errors) : 0;
          var alwaysShow = Boolean(props && props.alwaysShowBadge);
          if (!alwaysShow && !running && calls === 0 && errors === 0) {
            return null;
          }
          var text = "无限五代 " + VERSION + " · 多引擎";
          if (running) {
            text = "IG5 分析中: " + running;
          } else if (calls > 0) {
            text = "IG5 ✓ " + calls + (errors ? " · ✗" + errors : "");
          }

          return el(
            "div",
            { className: "ig5-badge-wrap" },
            el(
              "div",
              {
                className: "ig5-badge",
                title: "点击打开「IG5 逆向工作台」",
                onClick: function () { if (typeof props.openView === "function") props.openView("ig5", { kind: IG5_FOCUS_KIND, open: true }); else activateTopTab(WORKBENCH_TAB_LABEL); }
              },
              el("span", {
                className: "ig5-dot " + (running ? "ig5-pulse" : ""),
                style: { background: running ? "var(--dsw-alias-state-warn-primary, #f59e0b)" : "var(--dsw-alias-state-success-primary, #10b981)" }
              }),
              el("span", null, text)
            )
          );
        }

        /* ── DSH 0.3 Conversation View 焦点目标（只承载静态地址导航，不参与对话聚合） ── */
        var IG5_EMPTY_VIEW = Object.freeze({});
        function registerIg5ConversationView(ctx) {
          var conversation = ctx && ctx.uiConversation;
          if (!conversation || !conversation.views || typeof conversation.views.register !== "function") return;
          try {
            conversation.views.register({
              target: "ig5",
              accepts: [IG5_FOCUS_KIND],
              create: function () {
                return {
                  empty: IG5_EMPTY_VIEW,
                  replace: function () { return IG5_EMPTY_VIEW; },
                  apply: function () { return IG5_EMPTY_VIEW; },
                };
              },
            });
          } catch (e) {
            diag("view-target-register-error", e && e.message);
          }
        }

        /* ── 插件生命周期挂载 ── */
        function apply(ctx) {
          diag("apply-start", "version " + VERSION);
          registerIg5ConversationView(ctx);

          try {
            ctx.slots.inject("conversation.input.dock", function () {
              return ctx.slots.register(
                { name: "conversation.input.dock", id: "ig5-badge", order: 31 },
                function (props) { return el(Ig5Badge, Object.assign({}, props, { ig5ctx: ctx })); }
              );
            });
          } catch (e) {
            diag("badge-register-error", e && e.message);
          }

          try {
            ctx.slots.inject("conversation.view", function () {
              diag("view-tab-slot", "conversation.view 声明就绪");
              return ctx.slots.register(
                {
                  name: "conversation.view",
                  id: "ig5",
                  order: 25,
                  label: function () { return WORKBENCH_TAB_LABEL; },
                },
                function (props) { return el(Ig5Workbench, props); }
              );
            });
          } catch (e) {
            diag("view-tab-error", e && e.message);
          }

          try {
            ctx.slots.inject("sidebar.panellist", function () {
              return ctx.slots.register(
                { name: "sidebar.panellist", id: PANEL_ID, order: 55, label: function () { return WORKBENCH_TAB_LABEL; } },
                function () {
                  return el("svg", { width: 16, height: 16, viewBox: "0 0 16 16", fill: "currentColor" },
                    el("path", { d: "M2.5 3h4.6v2.1H4.7v5.8h2.4V13H2.5V3zm11 0H8.9v2.1h2.4v5.8H8.9V13h4.6V3zM6.6 7.2h2.8v1.6H6.6V7.2z" })
                  );
                }
              );
            });
          } catch (e) {}

          try {
            ctx.slots.inject("main", function () {
              return ctx.slots.register({ name: "main", key: PANEL_ID }, function (props) {
                return el(Ig5Workbench, props);
              });
            });
          } catch (e) {}
        }

        exports.name = PLUGIN_ID;
        exports.inject = inject;
        exports.apply = apply;
        // Exposed without side effects for deterministic renderer regression and local preview.
        exports.__test = { normalizeScan: normalizeScan, buildAnalysisDraft: buildAnalysisDraft, ScanView: Ig5ScanView, AnalysisDraft: AnalysisDraft, AnalysisView: Ig5AnalysisView, cfgFitCamera: cfgFitCamera, EnvironmentCard: Ig5EnvironmentCard, cfgPinchStart: cfgPinchStart, cfgPinchCamera: cfgPinchCamera, engineName: engineName, sessionIdentity: sessionIdentity, parseWorkbenchFocus: parseWorkbenchFocus, layoutCfg: layoutCfg, highlightParts: highlightParts, renderCodeLines: renderCodeLines, normalizeAudit: normalizeAudit, normalizedTarget: normalizedTarget, buildStructDraft: buildStructDraft, makeRequestGate: makeRequestGate, CfgGraph: CfgGraph, StructEditor: StructEditor, FunctionsView: Ig5FunctionsView, StringsView: Ig5StringsView, ListingView: Ig5ListingView, PatchesView: Ig5PatchesView, RuntimeView: Ig5RuntimeView, IrView: Ig5IrView, OverviewCard: Ig5OverviewCard, Workbench: Ig5Workbench };
        exports.__test.analysisReuseDraft = analysisReuseDraft;
        exports.__test.AnalysisEvidence = AnalysisEvidence;
        exports.__test.FusionEvidence = FusionEvidence;
        exports.__test.normalizeReadData = normalizeReadData;
        exports.__test.readData = readData;
        exports.__test.captureReadSnapshot = captureReadSnapshot;
        exports.__test.ToolsMatrixView = Ig5ToolsMatrixView;
        exports.__test.CaptureView = Ig5CaptureView;
        exports.__test.InvestigationView = Ig5InvestigationOverview;
        exports.__test.ResearchWorkspace = Ig5InvestigationView;
        exports.__test.KnowledgeView = Ig5KnowledgeView;
        exports.__test.CaptureMessage = CaptureMessage;
        exports.__test.buildCaptureDraft = buildCaptureDraft;
        exports.__test.capturePreview = capturePreview;
        exports.__test.runWorkbenchAction = runWorkbenchAction;
        exports.__test.tokenizeC = tokenizeC;
        exports.__test.renderHighlightedCode = renderHighlightedCode;
        exports.__test.QuickActionBar = Ig5QuickActionBar;
        exports.__test.UnpackView = Ig5UnpackView;
        exports.__test.renderColoredAsmRows = renderColoredAsmRows;
        exports.__test.renderImHexInspector = renderImHexInspector;
        exports.__test.renderEntropyRibbon = renderEntropyRibbon;
        exports.__test.AiMissionControl = Ig5AiMissionControl;
        return module.exports;
      },
    });
  } catch (err) {
    console.warn("[AI Client Sandbox] dsh-infinite-gen-5 runtime error:", err);
  }
})();
