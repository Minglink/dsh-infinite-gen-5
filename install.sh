#!/usr/bin/env bash
# Infinite Gen 5 (IG5) Cross-Platform Lite-Core Installer (Linux & macOS)
# Configures IG5 MCP Server, skills, and agents for Claude Code, OpenAI Codex,
# Antigravity, and/or DeepSeek Harness while auto-discovering local RE toolchains
# (Ghidra, JDK 21, Python 3 / pyghidra, GDB, LLDB, Frida, Rizin, ILSpy, JADX, etc.).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$SCRIPT_DIR"
if [[ ! -f "$REPO_ROOT/mcp_server.js" ]]; then
  echo "[X] Cannot locate mcp_server.js under $REPO_ROOT" >&2
  exit 1
fi

TARGETS="all"
TOOLSET="full"
APPROVAL_POLICY="auto"
GHIDRA_HOME="${IG5_GHIDRA_HOME:-${GHIDRA_INSTALL_DIR:-}}"
JAVA_HOME_OPT="${IG5_JAVA_HOME:-${JAVA_HOME:-}}"
PYTHON_OPT="${IG5_PYTHON:-}"
DRY_RUN=0
CHECK_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --targets) TARGETS="$2"; shift 2 ;;
    --toolset) TOOLSET="$2"; shift 2 ;;
    --approval-policy) APPROVAL_POLICY="$2"; shift 2 ;;
    --ghidra-home) GHIDRA_HOME="$2"; shift 2 ;;
    --java-home) JAVA_HOME_OPT="$2"; shift 2 ;;
    --python) PYTHON_OPT="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --check) CHECK_ONLY=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: ./install.sh [options]
  --targets <all|claude|codex|antigravity|dsh>  Comma-separated hosts (default: all)
  --toolset <full|core>                         Initial MCP toolset (default: full)
  --approval-policy <auto|two-step|tiered>      Approval mode (default: auto)
  --ghidra-home <dir>                           Local Ghidra 12.x installation directory
  --java-home <dir>                             Local JDK 21 installation directory
  --python <path>                               Python 3 interpreter (with pyghidra/frida)
  --check                                       Discover local RE toolchain and exit
  --dry-run                                     Print planned actions without writing
EOF
      exit 0
      ;;
    *) echo "[X] Unknown option: $1" >&2; exit 1 ;;
  esac
done

if ! command -v node >/dev/null 2>&1; then
  echo "[X] Node.js (>= 20) is required to run IG5 MCP Server." >&2
  exit 1
fi

echo "================================================================"
echo "  Infinite Gen 5 (IG5) · Cross-Platform Lite-Core Setup"
echo "  Platform: $(uname -s)-$(uname -m) | Node: $(node -v)"
echo "================================================================"

# Auto-discover local RE toolchain via IG5's cross-platform discovery module
node --input-type=module -e "
import { discoverToolchain } from './source/host_toolchain_discovery.js';
const info = discoverToolchain({ probePython: true });
console.log(JSON.stringify(info, null, 2));
" -- "$REPO_ROOT"

if [[ "$CHECK_ONLY" -eq 1 ]]; then
  exit 0
fi

# Delegate multi-host registration to scripts/install_multihost.sh
exec bash "$REPO_ROOT/scripts/install_multihost.sh" \
  --targets "$TARGETS" \
  --toolset "$TOOLSET" \
  --approval-policy "$APPROVAL_POLICY" \
  ${GHIDRA_HOME:+--ghidra-home "$GHIDRA_HOME"} \
  ${JAVA_HOME_OPT:+--java-home "$JAVA_HOME_OPT"} \
  ${PYTHON_OPT:+--python "$PYTHON_OPT"} \
  $([[ "$DRY_RUN" -eq 1 ]] && echo "--dry-run")
