# Infinite Gen 5 (IG5) for Pi Coding Agent (`@mariozechner/pi-coding-agent`)

IG5 supports **Pi Coding Agent** via two seamless paths (both installed automatically by `install_multihost.ps1 -Targets pi` / `install_multihost.sh --targets pi`):

1. **Native In-Process Extension (Zero External Adapter)**:
   - Installs `extensions/ig5.mjs` + `extensions/ig5_source.json` into `~/.pi/agent/extensions/`
   - Directly registers all 44 IG5 reverse-engineering tools + `ig5_workbench` via `pi.registerTool()`
   - Shares the exact same `runtimes/` (~415 MB) with DeepSeek Harness, Antigravity, Claude Code, and Codex
2. **Standard MCP Config (`~/.pi/agent/mcp.json`)**:
   - Losslessly merges `mcpServers.ig5-workbench` for users running `pi-mcp-adapter` or `pi-mcp-extension`
3. **9 Workflow Skills (`~/.pi/agent/skills/`)**:
   - Installs all 8 core IG5 RE skills + `/ig5` command skill (`SKILL.md`)

## Quick Install

```powershell
# Windows
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install_multihost.ps1 -Targets pi
```

```bash
# Linux / macOS
bash ./scripts/install_multihost.sh --targets pi
```

You can also test ephemerally without installing globally:

```bash
pi -e ./hosts/pi/extensions/ig5.mjs
```
