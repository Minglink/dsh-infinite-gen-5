#!/usr/bin/env bash
# Multi-Host POSIX Installer for Infinite Gen 5 (IG5) on Linux & macOS.
# Safely merges MCP configurations via scripts/merge_mcp_config.mjs with atomic backups.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MCP_SERVER="$REPO_ROOT/mcp_server.js"
HELPER="$SCRIPT_DIR/merge_mcp_config.mjs"

TARGETS="all"
TOOLSET="full"
APPROVAL_POLICY="auto"
GHIDRA_HOME="${IG5_GHIDRA_HOME:-${GHIDRA_INSTALL_DIR:-}}"
JAVA_HOME_OPT="${IG5_JAVA_HOME:-${JAVA_HOME:-}}"
PYTHON_OPT="${IG5_PYTHON:-}"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --targets) TARGETS="$2"; shift 2 ;;
    --toolset) TOOLSET="$2"; shift 2 ;;
    --approval-policy) APPROVAL_POLICY="$2"; shift 2 ;;
    --ghidra-home) GHIDRA_HOME="$2"; shift 2 ;;
    --java-home) JAVA_HOME_OPT="$2"; shift 2 ;;
    --python) PYTHON_OPT="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "[X] Unknown option: $1" >&2; exit 1 ;;
  esac
done

want_target() {
  local name="$1"
  [[ "$TARGETS" == "all" || ",$TARGETS," == *",$name,"* ]]
}

copy_skills() {
  local dest="$1"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Sync skills -> $dest"
    return
  fi
  mkdir -p "$dest"
  for skill_dir in "$REPO_ROOT"/skills/ig5* "$REPO_ROOT"/hosts/antigravity/skills/ig5*; do
    [[ -d "$skill_dir" ]] || continue
    local bname
    bname="$(basename "$skill_dir")"
    rm -rf "${dest:?}/$bname"
    cp -R "$skill_dir" "$dest/$bname"
  done
}

merge_json_host() {
  local host="$1"
  local cfg_path="$2"
  local binding_path="${3:-}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Merge $host MCP config -> $cfg_path"
    return
  fi
  mkdir -p "$(dirname "$cfg_path")"
  if [[ -n "$binding_path" ]]; then mkdir -p "$(dirname "$binding_path")"; fi
  node --input-type=module - "$HELPER" "$host" "$cfg_path" "$binding_path" "$MCP_SERVER" "$REPO_ROOT" "$TOOLSET" "$APPROVAL_POLICY" "$GHIDRA_HOME" "$JAVA_HOME_OPT" "$PYTHON_OPT" <<'NODE'
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

const [helper, host, cfgPath, bindingPath, server, root, toolset, approvalPolicy, ghidraHome, javaHome, pythonExe] = process.argv.slice(2);
const original = fs.existsSync(cfgPath) ? fs.readFileSync(cfgPath, 'utf8') : '';
const oldBinding = bindingPath && fs.existsSync(bindingPath) ? fs.readFileSync(bindingPath, 'utf8') : '';
const req = {
  host,
  config: original,
  ...(bindingPath ? { binding: oldBinding } : {}),
  server,
  root,
  runtime: '',
  runtimeExplicit: false,
  toolset,
  approvalPolicy,
};
const payload = Buffer.from(JSON.stringify(req), 'utf8').toString('base64');
const run = spawnSync(process.execPath, [helper], { input: payload, encoding: 'utf8' });
if (run.status !== 0 || !run.stdout.trim()) {
  console.error(run.stderr || `Failed to merge ${host} config`);
  process.exit(1);
}
const resp = JSON.parse(Buffer.from(run.stdout.trim(), 'base64').toString('utf8'));
let parsed = JSON.parse(resp.config);
const serverObj = parsed.mcpServers?.['ig5-workbench'];
if (serverObj && serverObj.env) {
  if (ghidraHome) serverObj.env.IG5_GHIDRA_HOME = ghidraHome;
  if (javaHome) serverObj.env.IG5_JAVA_HOME = javaHome;
  if (pythonExe) serverObj.env.IG5_PYTHON = pythonExe;
}
const updated = JSON.stringify(parsed, null, 2) + '\n';
if (fs.existsSync(cfgPath)) fs.copyFileSync(cfgPath, `${cfgPath}.bak-ig5`);
fs.writeFileSync(cfgPath, updated, 'utf8');
if (bindingPath && resp.binding) {
  if (fs.existsSync(bindingPath)) fs.copyFileSync(bindingPath, `${bindingPath}.bak-ig5`);
  fs.writeFileSync(bindingPath, resp.binding, 'utf8');
}
console.log(`[OK] ${host} MCP config updated -> ${cfgPath}`);
NODE
}

if want_target claude; then
  merge_json_host "claude" "$HOME/.claude.json"
  copy_skills "$HOME/.claude/skills"
  if [[ "$DRY_RUN" -eq 0 && -f "$REPO_ROOT/agents/ig5-reverser.md" ]]; then
    mkdir -p "$HOME/.claude/agents"
    cp "$REPO_ROOT/agents/ig5-reverser.md" "$HOME/.claude/agents/ig5-reverser.md"
  fi
  echo "[OK] Claude Code configured (MCP + skills + ig5-reverser agent)"
fi

if want_target codex; then
  CODEX_HOME="${CODEX_HOME:-$HOME/.codex}"
  copy_skills "$CODEX_HOME/skills"
  CODEX_CFG="$CODEX_HOME/config.toml"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Configure Codex -> $CODEX_CFG"
  else
    mkdir -p "$CODEX_HOME"
    if [[ ! -f "$CODEX_CFG" ]] || ! grep -q '^\[mcp_servers\.ig5_workbench\]' "$CODEX_CFG"; then
      cat >> "$CODEX_CFG" <<EOF

[mcp_servers.ig5_workbench]
command = "node"
args = ["$MCP_SERVER", "--toolset", "$TOOLSET", "--approval-policy", "$APPROVAL_POLICY"]
EOF
      if [[ -n "$GHIDRA_HOME" || -n "$JAVA_HOME_OPT" || -n "$PYTHON_OPT" ]]; then
        echo "[mcp_servers.ig5_workbench.env]" >> "$CODEX_CFG"
        [[ -n "$GHIDRA_HOME" ]] && echo "IG5_GHIDRA_HOME = \"$GHIDRA_HOME\"" >> "$CODEX_CFG"
        [[ -n "$JAVA_HOME_OPT" ]] && echo "IG5_JAVA_HOME = \"$JAVA_HOME_OPT\"" >> "$CODEX_CFG"
        [[ -n "$PYTHON_OPT" ]] && echo "IG5_PYTHON = \"$PYTHON_OPT\"" >> "$CODEX_CFG"
      fi
    fi
    echo "[OK] Codex CLI configured -> $CODEX_CFG"
  fi
fi

if want_target antigravity; then
  AGY_DEST="$HOME/.gemini/config/plugins/ig5-workbench"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Sync Antigravity plugin -> $AGY_DEST"
  else
    mkdir -p "$AGY_DEST"
    cp -R "$REPO_ROOT/hosts/antigravity/." "$AGY_DEST/"
    copy_skills "$AGY_DEST/skills"
    merge_json_host "antigravity" "$AGY_DEST/mcp_config.json" "$AGY_DEST/sidecars/ig5_panel/ig5_source.json"
    echo "[OK] Antigravity plugin installed -> $AGY_DEST"
  fi
fi

if want_target pi; then
  PI_AGENT_DIR="${PI_HOME:-$HOME/.pi/agent}"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] Configure Pi Coding Agent -> $PI_AGENT_DIR"
  else
    mkdir -p "$PI_AGENT_DIR/extensions"
    cp "$REPO_ROOT/hosts/pi/extensions/ig5.mjs" "$PI_AGENT_DIR/extensions/ig5.mjs"
    cat > "$PI_AGENT_DIR/extensions/ig5_source.json" <<EOF
{
  "bridgeClient": "pi",
  "toolset": "$TOOLSET",
  "approvalPolicy": "$APPROVAL_POLICY",
  "repoRoot": "$REPO_ROOT",
  "runtimeRoot": ""
}
EOF
    copy_skills "$PI_AGENT_DIR/skills"
    merge_json_host "pi" "$PI_AGENT_DIR/mcp.json"
    echo "[OK] Pi Coding Agent configured (native extension + MCP + 9 skills) -> $PI_AGENT_DIR"
  fi
fi

if want_target dsh; then
  DSH_HOME="${DSH_HOME:-$HOME/.dsh}"
  if [[ -d "$DSH_HOME/profiles" ]]; then
    echo "[INFO] For DeepSeek Harness on Linux/macOS, link the plugin into your profile via:"
    echo "       dsh plugin add file:$REPO_ROOT"
  else
    echo "[SKIP] DSH home ($DSH_HOME/profiles) not found; skipped DSH target."
  fi
fi

echo ""
echo "[DONE] IG5 Lite-Core setup complete. Restart your AI host and run ig5_doctor."
