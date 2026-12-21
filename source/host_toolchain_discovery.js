import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const TOOL_SPECS = [
  { id: 'ghidra', kind: 'static-engine', commands: ['analyzeHeadless'], envKeys: ['IG5_GHIDRA_HOME', 'GHIDRA_INSTALL_DIR'] },
  { id: 'gdb', kind: 'debugger', commands: ['gdb'] },
  { id: 'lldb', kind: 'debugger', commands: ['lldb'] },
  { id: 'frida', kind: 'instrumentation', commands: ['frida'] },
  { id: 'rizin', kind: 'static-engine', commands: ['rizin', 'r2'] },
  { id: 'ilspycmd', kind: 'decompiler', commands: ['ilspycmd'] },
  { id: 'dotnet', kind: 'sdk', commands: ['dotnet'] },
  { id: 'jadx', kind: 'decompiler', commands: ['jadx'] },
  { id: 'pycdc', kind: 'decompiler', commands: ['pycdc'] },
  { id: 'blutter', kind: 'decompiler', commands: ['blutter'] },
  { id: 'goresym', kind: 'symbol-recovery', commands: ['GoReSym', 'goresym'] },
  { id: 'go', kind: 'sdk', commands: ['go'] },
  { id: 'diec', kind: 'triage', commands: ['diec'] },
  { id: 'capa', kind: 'triage', commands: ['capa'] },
  { id: 'unblob', kind: 'firmware', commands: ['unblob'] },
  { id: 'binwalk', kind: 'firmware', commands: ['binwalk'] },
  { id: 'upx', kind: 'unpacker', commands: ['upx'] },
  { id: 'yara', kind: 'triage', commands: ['yara-x', 'yr', 'yara'] },
];

function findExecutableOnPath(names, env = process.env, platform = process.platform) {
  const pathEnv = env.PATH || env.Path || '';
  if (!pathEnv) return null;
  const sep = platform === 'win32' ? ';' : ':';
  const exts = platform === 'win32'
    ? (env.PATHEXT || '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean)
    : [''];
  for (const rawDir of pathEnv.split(sep)) {
    const dir = rawDir.trim().replace(/^"|"$/g, '');
    if (!dir) continue;
    for (const name of names) {
      for (const ext of exts) {
        const hasExt = platform === 'win32' && /\.[A-Za-z0-9]+$/.test(name);
        const candidate = path.join(dir, hasExt ? name : name + ext);
        try {
          const st = fs.statSync(candidate);
          if (st.isFile()) return candidate;
        } catch {}
      }
    }
  }
  return null;
}

function findGhidraInstallDir(env = process.env, platform = process.platform, pluginRoot = PLUGIN_ROOT) {
  for (const key of ['IG5_GHIDRA_HOME', 'GHIDRA_INSTALL_DIR']) {
    const val = env[key];
    if (val && fs.existsSync(path.join(val, 'Ghidra', 'application.properties'))) {
      return { path: path.resolve(val), source: `env:${key}` };
    }
  }
  const bundledRoot = path.join(pluginRoot, 'runtimes', 'ghidra');
  try {
    for (const entry of fs.readdirSync(bundledRoot, { withFileTypes: true })) {
      if (entry.isDirectory() && entry.name.startsWith('ghidra_')) {
        const full = path.join(bundledRoot, entry.name);
        if (fs.existsSync(path.join(full, 'Ghidra', 'application.properties'))) {
          return { path: full, source: 'bundled' };
        }
      }
    }
  } catch {}
  const searchRoots = platform === 'win32'
    ? [path.join(os.homedir(), 'ghidra'), 'C:\\ghidra']
    : ['/opt', '/usr/local', path.join(os.homedir(), 'tools'), os.homedir(), '/Applications'];
  for (const root of searchRoots) {
    try {
      for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
        if (!entry.isDirectory() || !/^ghidra[_-]/i.test(entry.name)) continue;
        const full = path.join(root, entry.name);
        if (fs.existsSync(path.join(full, 'Ghidra', 'application.properties'))) {
          return { path: full, source: 'system-scan' };
        }
      }
    } catch {}
  }
  return null;
}

function probePythonModules(pythonExe, modules) {
  if (!pythonExe || !modules.length) return {};
  try {
    const code = `import json, importlib.util; mods=${JSON.stringify(modules)}; print(json.dumps({m: bool(importlib.util.find_spec(m)) for m in mods}))`;
    const run = spawnSync(pythonExe, ['-B', '-c', code], { encoding: 'utf8', timeout: 5000, windowsHide: true });
    if (run.status === 0 && run.stdout?.trim()) return JSON.parse(run.stdout.trim());
  } catch {}
  return {};
}

/**
 * Discover built-in IG5 engines and optional external open-source RE tools
 * across Windows, Linux, and macOS without executing any target sample.
 */
export function discoverToolchain({
  env = process.env,
  platform = process.platform,
  arch = process.arch,
  pluginRoot = PLUGIN_ROOT,
  probePython = false,
} = {}) {
  const bundled = {
    unicorn: fs.existsSync(path.join(pluginRoot, 'worker', 'vendor', 'unicorn', '__init__.py')),
    triton: fs.existsSync(path.join(pluginRoot, 'worker', 'trace_vendor', 'triton.cp312-win_amd64.pyd'))
      || fs.existsSync(path.join(pluginRoot, 'worker', 'trace_vendor', 'triton.so')),
    mergen: fs.existsSync(path.join(pluginRoot, 'runtimes', 'mergen', 'lifter.exe')),
    scyllahide: fs.existsSync(path.join(pluginRoot, 'runtimes', 'scyllahide', 'InjectorCLIx64.exe')),
    x64dbg: fs.existsSync(path.join(pluginRoot, 'runtimes', 'x64dbg', 'runtime.json')),
    xdec: fs.existsSync(path.join(pluginRoot, 'adapters', 'xdec', 'builtin_arm64.py')),
    posixDbgAdapter: fs.existsSync(path.join(pluginRoot, 'adapters', 'posix_dbg', 'adapter.py')),
    capaBuiltin: fs.existsSync(path.join(pluginRoot, 'worker', 'capa_engine.py')),
    flossBuiltin: fs.existsSync(path.join(pluginRoot, 'worker', 'floss_strings.py')),
    modernLangRe: fs.existsSync(path.join(pluginRoot, 'worker', 'modern_lang_re.py')),
    osEmulator: fs.existsSync(path.join(pluginRoot, 'worker', 'os_emulator.py')),
    mbaSimplifier: fs.existsSync(path.join(pluginRoot, 'worker', 'mba_simplifier.py')),
    equivVerifier: fs.existsSync(path.join(pluginRoot, 'worker', 'equiv_verifier.py')),
    peSieveBuiltin: fs.existsSync(path.join(pluginRoot, 'worker', 'pe_sieve_scanner.py')),
    desktopFrida: fs.existsSync(path.join(pluginRoot, 'worker', 'desktop_frida_worker.py')),
    hexpatBuiltin: fs.existsSync(path.join(pluginRoot, 'source', 'analysis_hexpat.js')),
    traceTimeline: fs.existsSync(path.join(pluginRoot, 'source', 'analysis_trace_timeline.js')),
  };

  const ghidraFound = findGhidraInstallDir(env, platform, pluginRoot);
  const external = {};
  for (const spec of TOOL_SPECS) {
    if (spec.id === 'ghidra') {
      external.ghidra = ghidraFound
        ? { available: true, kind: spec.kind, path: ghidraFound.path, source: ghidraFound.source }
        : { available: false, kind: spec.kind, path: null, source: null };
      continue;
    }
    const found = findExecutableOnPath(spec.commands, env, platform);
    external[spec.id] = { available: Boolean(found), kind: spec.kind, path: found };
  }

  let pythonPackages = null;
  if (probePython) {
    const sysPy = findExecutableOnPath(platform === 'win32' ? ['python', 'python3'] : ['python3', 'python'], env, platform);
    pythonPackages = probePythonModules(sysPy, ['frida', 'triton', 'unicorn', 'yara_x', 'capa', 'speakeasy', 'qiling', 'z3', 'lief', 'pefile', 'pyghidra']);
  }

  const mode = bundled.x64dbg && ghidraFound?.source === 'bundled'
    ? 'windows-self-contained'
    : 'cross-platform-lite-core';

  return {
    schema: 'ig5.toolchain-discovery.v1',
    platform: `${platform}-${arch}`,
    mode,
    bundled,
    external,
    ...(pythonPackages ? { pythonPackages } : {}),
    debugBackends: [
      ...(platform === 'win32' && bundled.x64dbg ? ['x64dbg'] : []),
      ...(external.frida.available ? ['frida'] : []),
      ...(platform !== 'win32' && external.gdb.available ? ['gdb'] : []),
      ...(platform !== 'win32' && external.lldb.available ? ['lldb'] : []),
    ],
  };
}
