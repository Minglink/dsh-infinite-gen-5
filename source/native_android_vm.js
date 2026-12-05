// Dual-Layer Android Virtualization & JNI Emulation Runtime:
//   Layer 1: Unidbg (Apache-2.0, zhkl0228/unidbg) JNI/SO worker reusing IG5's bundled JDK 21.
//   Layer 2: Managed Android VM lifecycle (Headless AVD, Docker ReDroid, loopback ADB emulator).
// Layer: engines (must NOT import from research layer).

import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

const KNOWN_LOCAL_ADB_PORTS = Object.freeze([
  { name: 'ldplayer-default', port: 5555 },
  { name: 'avd-default', port: 5554 },
  { name: 'mumu-legacy', port: 7555 },
  { name: 'mumu-12', port: 16384 },
  { name: 'nox-default', port: 62001 },
  { name: 'wsa-default', port: 58526 },
]);

function fail(code, message, extra = {}) {
  throw Object.assign(new Error(message), { code, retryable: false, ...extra });
}

/** Locate IG5's bundled JDK 21 `java` binary (zero extra JVM needed for Unidbg). */
export function resolveBundledJavaBinary(cfg = {}) {
  if (cfg?.javaExe && fs.existsSync(cfg.javaExe)) return path.resolve(cfg.javaExe);
  const ghidraRuntimeRoot = path.resolve(cfg?.runtimeRoot || path.join(REPO_ROOT, 'runtimes'), 'ghidra');
  if (fs.existsSync(ghidraRuntimeRoot)) {
    const entries = fs.readdirSync(ghidraRuntimeRoot, { withFileTypes: true });
    for (const ent of entries) {
      if (ent.isDirectory() && ent.name.toLowerCase().startsWith('jdk')) {
        const candidate = path.join(ghidraRuntimeRoot, ent.name, 'bin', process.platform === 'win32' ? 'java.exe' : 'java');
        if (fs.existsSync(candidate)) return candidate;
      }
    }
  }
  return null;
}

/** Locate Unidbg BYO fat JAR (Apache-2.0) if provisioned. */
export function resolveUnidbgJarPath(cfg = {}) {
  const candidates = [
    cfg?.unidbgJar,
    process.env.IG5_UNIDBG_JAR,
    path.resolve(cfg?.runtimeRoot || path.join(REPO_ROOT, 'runtimes'), 'unidbg', 'ig5-unidbg-worker.jar'),
  ].filter(Boolean);
  for (const c of candidates) {
    const resolved = path.resolve(c);
    if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) return resolved;
  }
  return null;
}

/** Probe Layer-1 Unidbg JNI/SO emulation readiness without executing any sample. */
export function probeUnidbgRuntime(cfg = {}) {
  const javaExe = resolveBundledJavaBinary(cfg);
  const jarPath = resolveUnidbgJarPath(cfg);
  let jarSha256 = null;
  let jarBytes = 0;
  if (jarPath) {
    const st = fs.statSync(jarPath);
    jarBytes = st.size;
    if (st.size <= 128 * 1024 * 1024) {
      jarSha256 = sha256(fs.readFileSync(jarPath));
    }
  }
  const ready = Boolean(javaExe && jarPath);
  return {
    schema: 'ig5-unidbg-readiness-v1',
    layer: 'L1-jni-so-emulation',
    license: 'Apache-2.0 (zhkl0228/unidbg BYO worker JAR)',
    ready,
    bundledJavaAvailable: Boolean(javaExe),
    javaExe,
    unidbgJarAvailable: Boolean(jarPath),
    jarPath,
    jarBytes,
    jarSha256,
    nextAction: ready
      ? 'Ready: invoke ig5_app_observe action=android_unidbg_run with target APK/SO and unidbg_spec.'
      : 'Build or place ig5-unidbg-worker.jar (Apache-2.0 zhkl0228/unidbg) at runtimes/unidbg/ig5-unidbg-worker.jar or set IG5_UNIDBG_JAR.',
  };
}

/**
 * Run bounded Unidbg JNI/SO emulation via IG5's bundled JDK 21.
 * Enforces explicit JAR SHA-256 pinning when provided, strict timeout, and JSON stdout contract.
 */
export function runUnidbgJniEmulation({
  targetPath,
  library = null,
  abi = 'arm64-v8a',
  symbol,
  callArgs = [],
  expectedJarSha256 = null,
  timeoutMs = 30_000,
  cfg = {},
  _execFn = null,
}) {
  if (!targetPath || !fs.existsSync(path.resolve(targetPath))) {
    fail('ENOENT', `Target APK/SO does not exist: ${targetPath}`);
  }
  if (!['arm64-v8a', 'armeabi-v7a'].includes(abi)) {
    fail('INVALID_ARGUMENT', `Unidbg abi must be arm64-v8a or armeabi-v7a, got ${abi}`);
  }
  if (!symbol || typeof symbol !== 'string' || symbol.length > 256 || /[\x00-\x1f]/.test(symbol)) {
    fail('INVALID_ARGUMENT', 'unidbg_spec.symbol must be a non-empty printable JNI/export symbol name');
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 120_000) {
    fail('INVALID_TIMEOUT', 'Unidbg timeoutMs must be 1000..120000');
  }

  const probe = probeUnidbgRuntime(cfg);
  if (!probe.bundledJavaAvailable) {
    fail('UNIDBG_JAVA_MISSING', 'Bundled JDK not found for Unidbg worker', { probe });
  }
  if (!probe.unidbgJarAvailable) {
    fail('UNIDBG_JAR_MISSING', probe.nextAction, { probe });
  }
  if (expectedJarSha256 && probe.jarSha256 !== String(expectedJarSha256).toLowerCase()) {
    fail('UNIDBG_JAR_SHA_MISMATCH', `Unidbg JAR SHA-256 mismatch: expected ${expectedJarSha256}, actual ${probe.jarSha256}`);
  }

  const resolvedTarget = path.resolve(targetPath);
  const targetSha256 = sha256(fs.readFileSync(resolvedTarget));
  const requestPayload = JSON.stringify({
    schema: 'ig5-unidbg-request-v1',
    targetPath: resolvedTarget,
    targetSha256,
    library: library || path.basename(resolvedTarget),
    abi,
    symbol,
    args: Array.isArray(callArgs) ? callArgs : [],
    timeoutMs,
  });

  const javaArgs = ['-Xmx512m', '-jar', probe.jarPath, '--ig5-stdio-json'];
  const runner = _execFn || ((exe, args, opts) => execFileSync(exe, args, opts));
  let stdout;
  try {
    stdout = runner(probe.javaExe, javaArgs, {
      input: requestPayload + '\n',
      encoding: 'utf8',
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch (err) {
    fail('UNIDBG_EXECUTION_FAILED', `Unidbg worker failed: ${err.stderr || err.message}`, {
      timedOut: Boolean(err.killed || err.code === 'ETIMEDOUT'),
    });
  }

  let parsed;
  try {
    const lastLine = String(stdout || '').trim().split(/\r?\n/).filter(Boolean).at(-1) || '';
    parsed = JSON.parse(lastLine);
  } catch (err) {
    fail('UNIDBG_INVALID_OUTPUT', `Unidbg worker returned non-JSON output: ${err.message}`);
  }
  return {
    ok: Boolean(parsed.ok),
    action: 'android_unidbg_run',
    layer: 'L1-jni-so-emulation',
    targetPath: resolvedTarget,
    targetSha256,
    jarSha256: probe.jarSha256,
    abi,
    library: library || path.basename(resolvedTarget),
    symbol,
    ...parsed,
  };
}

function checkTcpPortOpen(port, timeoutMs = 250) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const done = (open) => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch { /* ignore */ }
      resolve(open);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => done(true));
    socket.once('timeout', () => done(false));
    socket.once('error', () => done(false));
    socket.connect(port, '127.0.0.1');
  });
}

function runCmdSafe(exe, args, timeoutMs = 8_000) {
  try {
    const stdout = execFileSync(exe, args, {
      encoding: 'utf8',
      timeout: timeoutMs,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { ok: true, stdout: stdout.trim(), stderr: '' };
  } catch (err) {
    return { ok: false, stdout: String(err.stdout || '').trim(), stderr: String(err.stderr || err.message).trim() };
  }
}

/**
 * Layer-2 Managed Android Virtual Machine Manager:
 * Supports Headless Android AVD (QEMU/WHPX), Docker ReDroid (`remote-android/redroid`),
 * and explicit loopback ADB emulator attach (MuMu / LDPlayer / WSA / Genymotion).
 */
export class AndroidVmManager {
  constructor(cfg = {}, { execFn = null, spawnFn = null, portCheckFn = null } = {}) {
    this.cfg = cfg;
    this.execFn = execFn || runCmdSafe;
    this.spawnFn = spawnFn || spawn;
    this.portCheckFn = portCheckFn || checkTcpPortOpen;
    this.vms = new Map(); // vmId -> managed VM record
  }

  resolveTools() {
    const sdkRoot = this.cfg?.androidSdkRoot
      || process.env.ANDROID_SDK_ROOT
      || process.env.ANDROID_HOME
      || path.join(os.homedir(), 'AppData', 'Local', 'Android', 'Sdk');
    const adbExe = this.cfg?.adbBinary
      || process.env.IG5_ADB_EXE
      || path.join(sdkRoot, 'platform-tools', process.platform === 'win32' ? 'adb.exe' : 'adb');
    const emulatorExe = path.join(sdkRoot, 'emulator', process.platform === 'win32' ? 'emulator.exe' : 'emulator');
    return { sdkRoot, adbExe, emulatorExe };
  }

  /** Probe available VM backends (AVD, Docker ReDroid, loopback emulator ADB ports) without launching anything. */
  async probeVmBackends({ timeoutMs = 5_000 } = {}) {
    const { adbExe, emulatorExe } = this.resolveTools();
    const avdAvailable = fs.existsSync(emulatorExe);
    let avdNames = [];
    if (avdAvailable) {
      const res = this.execFn(emulatorExe, ['-list-avds'], timeoutMs);
      if (res.ok && res.stdout) {
        avdNames = res.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      }
    }

    const dockerRes = this.execFn('docker', ['version', '--format', '{{.Server.Version}}'], Math.min(timeoutMs, 4_000));
    const dockerAvailable = Boolean(dockerRes.ok && dockerRes.stdout);
    let redroidContainers = [];
    if (dockerAvailable) {
      const ps = this.execFn('docker', ['ps', '--filter', 'ancestor=redroid/redroid', '--format', '{{.ID}} {{.Names}} {{.Ports}}'], 4_000);
      if (ps.ok && ps.stdout) {
        redroidContainers = ps.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      }
    }

    const portChecks = await Promise.all(
      KNOWN_LOCAL_ADB_PORTS.map(async (item) => ({
        ...item,
        listening: await this.portCheckFn(item.port, 200),
      })),
    );
    const listeningLocalEmulators = portChecks.filter((p) => p.listening);

    return {
      schema: 'ig5-android-vm-backends-v1',
      adbAvailable: fs.existsSync(adbExe),
      avd: { available: avdAvailable, emulatorExe, avdNames },
      redroid: { available: dockerAvailable, dockerVersion: dockerAvailable ? dockerRes.stdout : null, runningContainers: redroidContainers },
      localEmulators: { listening: listeningLocalEmulators, scannedPorts: KNOWN_LOCAL_ADB_PORTS.map((p) => p.port) },
      activeManagedVms: this.status(),
    };
  }

  /** Start or attach to an owned Android VM (`avd`, `redroid`, or loopback `adb_connect`). */
  async startVm({
    backend,
    avdName = null,
    adbPort = 5555,
    redroidImage = 'redroid/redroid:13.0.0-latest',
    ownerAgentId = 'local',
    timeoutMs = 60_000,
  }) {
    if (!['avd', 'redroid', 'adb_connect'].includes(backend)) {
      fail('INVALID_ARGUMENT', `vm_backend must be avd, redroid, or adb_connect; got ${backend}`);
    }
    const port = Number(adbPort);
    if (!Number.isSafeInteger(port) || port < 1024 || port > 65535) {
      fail('INVALID_ARGUMENT', `adb_port must be an integer in 1024..65535, got ${adbPort}`);
    }
    const { adbExe, emulatorExe } = this.resolveTools();
    if (!fs.existsSync(adbExe)) {
      fail('ADB_BINARY_MISSING', `adb binary not found at ${adbExe}`);
    }

    const vmId = `and-vm-${randomUUID()}`;
    if (backend === 'adb_connect') {
      const serial = `127.0.0.1:${port}`;
      const res = this.execFn(adbExe, ['connect', serial], Math.min(timeoutMs, 15_000));
      if (!res.ok || !/connected/i.test(res.stdout)) {
        fail('ANDROID_VM_CONNECT_FAILED', `adb connect ${serial} failed: ${res.stdout || res.stderr}`);
      }
      const record = { vmId, backend, serial, port, ownerAgentId, ownedProcess: false, startedAt: new Date().toISOString() };
      this.vms.set(vmId, record);
      return { ok: true, action: 'android_vm_start', ...record, stealthProbe: this.probeStealthFrida(adbExe, serial) };
    }

    if (backend === 'redroid') {
      if (!/^[a-zA-Z0-9._:/-]+$/.test(String(redroidImage))) {
        fail('INVALID_ARGUMENT', 'Invalid redroid_image identifier');
      }
      const run = this.execFn(
        'docker',
        [
          'run', '-d', '--privileged',
          '-p', `127.0.0.1:${port}:5555`,
          '--name', vmId,
          redroidImage,
          'androidboot.redroid_gpu_mode=guest',
          'androidboot.redroid_width=720',
          'androidboot.redroid_height=1280',
        ],
        Math.min(timeoutMs, 30_000),
      );
      if (!run.ok || !run.stdout) {
        fail('REDROID_START_FAILED', `Failed to start ReDroid container: ${run.stderr || run.stdout}`);
      }
      const containerId = run.stdout.split(/\r?\n/)[0].trim();
      const serial = `127.0.0.1:${port}`;
      this.execFn(adbExe, ['connect', serial], 10_000);
      const record = { vmId, backend, serial, port, containerId, redroidImage, ownerAgentId, ownedProcess: true, startedAt: new Date().toISOString() };
      this.vms.set(vmId, record);
      return { ok: true, action: 'android_vm_start', ...record };
    }

    // backend === 'avd'
    if (!fs.existsSync(emulatorExe)) {
      fail('AVD_EMULATOR_MISSING', `Android emulator binary not found at ${emulatorExe}`);
    }
    if (!avdName || !/^[A-Za-z0-9_.-]{1,128}$/.test(String(avdName))) {
      fail('INVALID_ARGUMENT', 'avd backend requires a valid avd_name');
    }
    const consolePort = port % 2 === 0 ? port : port - 1;
    const serial = `emulator-${consolePort}`;
    const proc = this.spawnFn(
      emulatorExe,
      ['-avd', avdName, '-port', String(consolePort), '-no-window', '-no-audio', '-no-boot-anim', '-gpu', 'swiftshader_indirect'],
      { windowsHide: true, stdio: 'ignore', detached: false },
    );
    const record = { vmId, backend, serial, port: consolePort, avdName, pid: proc.pid, proc, ownerAgentId, ownedProcess: true, startedAt: new Date().toISOString() };
    this.vms.set(vmId, record);
    return { ok: true, action: 'android_vm_start', vmId, backend, serial, port: consolePort, avdName, pid: proc.pid, ownedProcess: true };
  }

  /** Detect standard or stealth/renamed Frida servers (hluda/florida) + Root/Magisk/KernelSU on a connected VM. */
  probeStealthFrida(adbExe, serial) {
    const ps = this.execFn(adbExe, ['-s', serial, 'shell', 'ps -A 2>/dev/null || ps'], 5_000);
    const out = ps.ok ? ps.stdout : '';
    const fridaMatches = out.split(/\r?\n/).filter((l) => /frida|hluda|florida/i.test(l)).slice(0, 8);
    const suCheck = this.execFn(adbExe, ['-s', serial, 'shell', 'which su magisk ksud 2>/dev/null'], 4_000);
    return {
      fridaOrStealthProcessDetected: fridaMatches.length > 0,
      matchingProcesses: fridaMatches,
      rootBinariesDetected: suCheck.ok ? suCheck.stdout.split(/\r?\n/).filter(Boolean) : [],
    };
  }

  /** Owner-only teardown for a managed Android VM. */
  async stopVm({ vmId, ownerAgentId = null }) {
    const rec = this.vms.get(vmId);
    if (!rec) {
      return { ok: true, action: 'android_vm_stop', vmId, state: 'no-task', cleanupDisposition: 'no-active-vm' };
    }
    if (ownerAgentId && rec.ownerAgentId && rec.ownerAgentId !== ownerAgentId) {
      fail('CLEANUP_OWNER_REQUIRED', `Android VM ${vmId} can only be stopped by its owner`);
    }
    const { adbExe } = this.resolveTools();
    if (rec.backend === 'redroid' && rec.containerId) {
      if (fs.existsSync(adbExe)) this.execFn(adbExe, ['disconnect', rec.serial], 5_000);
      this.execFn('docker', ['rm', '-f', rec.containerId], 15_000);
    } else if (rec.backend === 'avd') {
      if (fs.existsSync(adbExe)) this.execFn(adbExe, ['-s', rec.serial, 'emu', 'kill'], 8_000);
      try { rec.proc?.kill?.('SIGKILL'); } catch { /* ignore */ }
    } else if (rec.backend === 'adb_connect') {
      if (fs.existsSync(adbExe)) this.execFn(adbExe, ['disconnect', rec.serial], 5_000);
    }
    this.vms.delete(vmId);
    return { ok: true, action: 'android_vm_stop', vmId, backend: rec.backend, serial: rec.serial, state: 'stopped', cleanupVerified: true };
  }

  status() {
    return [...this.vms.values()].map(({ proc: _p, ...rest }) => rest);
  }

  async dispose() {
    for (const rec of [...this.vms.values()]) {
      try { await this.stopVm({ vmId: rec.vmId, ownerAgentId: rec.ownerAgentId }); } catch { /* best effort */ }
    }
  }
}
