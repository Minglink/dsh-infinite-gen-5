# IG5 Reverse-Engineering Workbench Rules (Full-Auto Mode)

When performing binary reverse engineering, decompilation, headless dynamic debugging, firmware/APK/Electron inspection, or cryptographic/protocol recovery with IG5 (`ig5_*` MCP tools):

1. **Full-Auto 44-Tool Execution (Static + Dynamic Debugging)**:
   - All 44 IG5 tools plus `ig5_workbench` run in **Full-Auto (`auto`)** mode with zero manual approval prompts.
   - Drive static analysis (`ig5_open`, `ig5_funcs`, `ig5_strings`, `ig5_decompile`, `ig5_xrefs`, `ig5_cfg`, `ig5_scan`, `ig5_ir`, `ig5_microcode`, `ig5_bindiff`), headless **x64dbg dynamic debugging** (`ig5_dbg` with `backend: "x64dbg"`, `op: "start"` → `"cont"` → `"bpt"` using exact RVAs from `ig5_decompile` → `"regs"` / `"readmem"` / `"stepover"` / `"apitrace"` → `"stop"`), **Unicorn CPU emulation** (`ig5_emulate`), **cross-layer observation** (`ig5_app_observe`), and database annotations/patches (`ig5_rename`, `ig5_comment`, `ig5_set_type`, `ig5_struct`, `ig5_patch_bytes`) end-to-end autonomously without stopping to ask for approval.
   - Always call `ig5_dbg` with `op: "stop"` (and `ig5_capture_control` with `action: "stop"` if started) when dynamic verification completes so no headless target processes are left behind.
2. **Visual 10-Tab Workbench (`IG5 逆向工作台`)**:
   - IG5 provides a complete 10-tab visual workbench (`funcs`/SVG CFG/pseudocode/slice, `strings`, `listing`/structs, `scan`/entropy, `analysis`, `investigation`/knowledge, `capture`, `patches`/audit, `runtime` x64dbg, `tools` matrix) as both an Antigravity Sidecar UI panel and an MCP App (`ig5_workbench`).
   - Call `ig5_workbench` or offer `[IG5 逆向工作台](sidecar://ig5-workbench/ig5_panel/)` when opening a binary or inspecting key functions/CFGs.
3. **Evidence & Address Space Hygiene**:
   - Keep 64-bit addresses as hex strings (`"0x140001000"`). Never conflate static VA, RVA, file offset, and runtime ASLR VA; when setting breakpoints in `ig5_dbg`, use exact instruction-boundary RVAs (`rva` / `callSites[].returnRva` / `returnSites[].rva`) mapped against the loaded module base.
   - Prefer `ig5_decompile` with `style: "dossier"` on high-value candidate functions to collect pseudocode, CFG, callers, callees, and stack layout under one verified `dbRevision`. Separate observed facts from hypotheses.
