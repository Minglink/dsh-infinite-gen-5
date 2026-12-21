// Static modern language/runtime analyzer runner (Go .gopclntab, .NET CIL/ilspycmd,
// Python .pyc/pycdc, Flutter/Dart AOT, React Native Hermes, Rust demangling).
// Layer: analysis.

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function resolvePython(cfg) {
  if (cfg?.ghidra?.pythonExe && fs.existsSync(cfg.ghidra.pythonExe)) return cfg.ghidra.pythonExe;
  const bundled = path.join(PLUGIN_ROOT, 'runtimes', 'ghidra', 'python', 'python.exe');
  if (fs.existsSync(bundled)) return bundled;
  return process.platform === 'win32' ? 'python' : 'python3';
}

export async function runModernLangRe(targetPath, { cfg, kind = 'auto', signal, timeoutMs = 45000 } = {}) {
  if (signal?.aborted) throw Object.assign(new Error('lang_re cancelled'), { code: 'ABORT_ERR' });
  const script = path.join(PLUGIN_ROOT, 'worker', 'modern_lang_re.py');
  const python = resolvePython(cfg);
  return new Promise((resolve, reject) => {
    let settled = false;
    let stdout = '';
    let stderr = '';
    const child = spawn(python, ['-I', '-B', '-X', 'utf8', script], {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(val);
    };
    const onAbort = () => {
      try { child.kill(); } catch {}
      finish(Object.assign(new Error('lang_re cancelled'), { code: 'ABORT_ERR' }));
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    const timer = setTimeout(() => {
      try { child.kill(); } catch {}
      finish(Object.assign(new Error(`lang_re timed out after ${timeoutMs}ms`), { code: 'TIMEOUT' }));
    }, timeoutMs);
    child.stdout.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr.on('data', d => { stderr = (stderr + d.toString('utf8')).slice(-16384); });
    child.once('error', finish);
    child.once('close', code => {
      if (code !== 0) {
        finish(Object.assign(new Error(stderr.trim() || `modern_lang_re exited ${code}`), { code: 'LANG_RE_FAILED' }));
        return;
      }
      try {
        const parsed = JSON.parse(stdout);
        if (!parsed.ok) finish(Object.assign(new Error(parsed.error?.message || 'lang_re failed'), { code: parsed.error?.code || 'LANG_RE_FAILED' }));
        else finish(null, parsed.report);
      } catch (e) {
        finish(Object.assign(new Error(`Invalid lang_re JSON: ${e.message}`), { code: 'LANG_RE_INVALID' }));
      }
    });
    child.stdin.end(JSON.stringify({ path: targetPath, kind }));
  });
}
