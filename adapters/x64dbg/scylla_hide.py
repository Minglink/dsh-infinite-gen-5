"""Pinned, target-scoped user-mode ScyllaHide sidecar for an approved start.

No arbitrary PID/path/profile API, no drivers, no privilege adjustment. This
changes the owned debuggee's environment and is never presented as passive.
"""
import ctypes
from ctypes import wintypes as w
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

MANIFEST_SHA256 = 'd6e2bb2f6c1ecb4a59a54a80c21a9475561b0fa877dbdc7b2a9c44e90d865a82'
PROFILE = 'scyllahide-thread-context'
SUPPORTED_PROFILES = (
    'scyllahide-thread-context',
    'scyllahide-standard',
    'scyllahide-protector-stealth',
    'scyllahide-vmp-sp',
)

# Fixed safety-invariant options that remain 0 across all user-mode profiles:
# RemoveDebugPrivileges, KillAntiAttach, PebOsBuildNumber, PreventThreadCreation, AutostartServer.
_BASE_INI_DEFAULTS = (
    ('DLLNormal', 1), ('DLLStealth', 0), ('DLLUnload', 0),
    ('GetLocalTimeHook', 0), ('GetSystemTimeHook', 0), ('GetTickCountHook', 0), ('GetTickCount64Hook', 0),
    ('KiUserExceptionDispatcherHook', 1), ('NtCloseHook', 0), ('NtContinueHook', 1), ('NtCreateThreadExHook', 0),
    ('NtGetContextThreadHook', 1), ('NtQueryInformationProcessHook', 0), ('NtQueryObjectHook', 0),
    ('NtQueryPerformanceCounterHook', 0), ('NtQuerySystemInformationHook', 0), ('NtQuerySystemTimeHook', 0),
    ('NtSetContextThreadHook', 1), ('NtSetDebugFilterStateHook', 0), ('NtSetInformationThreadHook', 1),
    ('NtSetInformationProcessHook', 0), ('NtUserBlockInputHook', 0), ('NtUserBuildHwndListHook', 0),
    ('NtUserFindWindowExHook', 0), ('NtUserQueryWindowHook', 0), ('NtUserGetForegroundWindowHook', 0),
    ('NtYieldExecutionHook', 0), ('OutputDebugStringHook', 0),
    ('PebBeingDebugged', 0), ('PebHeapFlags', 0), ('PebNtGlobalFlag', 0), ('PebStartupInfo', 0), ('PebOsBuildNumber', 0),
    ('PreventThreadCreation', 0), ('ProtectProcessId', 0), ('RemoveDebugPrivileges', 0), ('KillAntiAttach', 0),
    ('MalwareRunPeUnpacker', 0),
    ('handleExceptionPrint', 0), ('handleExceptionRip', 0), ('handleExceptionIllegalInstruction', 0),
    ('handleExceptionInvalidLockSequence', 0), ('handleExceptionNoncontinuableException', 0),
    ('handleExceptionAssertionFailure', 0), ('handleExceptionBreakpoint', 0),
    ('handleExceptionGuardPageViolation', 0), ('handleExceptionWx86Breakpoint', 0),
    ('AutostartServer', 0), ('BreakOnTLS', 0), ('FixOllyBugs', 0), ('RemoveEPBreak', 0),
    ('SkipEPOutsideCode', 0), ('X64Fix', 0), ('advancedGoto', 0), ('ignoreBadPEImage', 0),
    ('skipCompressedDoAnalyze', 0), ('skipCompressedDoNothing', 0), ('skipLoadDllDoLoad', 0),
    ('skipLoadDllDoNothing', 0), ('advancedInfobar', 0),
)

_STANDARD_OVERRIDES = {
    'PebBeingDebugged': 1, 'PebHeapFlags': 1, 'PebNtGlobalFlag': 1, 'PebStartupInfo': 1,
    'NtQueryInformationProcessHook': 1, 'NtQuerySystemInformationHook': 1, 'NtQueryObjectHook': 1,
    'NtCloseHook': 1, 'NtCreateThreadExHook': 1, 'NtSetDebugFilterStateHook': 1, 'OutputDebugStringHook': 1,
}

_STEALTH_OVERRIDES = {
    **_STANDARD_OVERRIDES,
    'DLLStealth': 1, 'DLLUnload': 1,
    'GetLocalTimeHook': 1, 'GetSystemTimeHook': 1, 'GetTickCountHook': 1, 'GetTickCount64Hook': 1,
    'NtQueryPerformanceCounterHook': 1, 'NtQuerySystemTimeHook': 1,
    'NtUserBuildHwndListHook': 1, 'NtUserFindWindowExHook': 1, 'NtUserQueryWindowHook': 1,
    'NtUserGetForegroundWindowHook': 1, 'NtYieldExecutionHook': 1,
}

# VMP 3.9.5+ and Safengine/Shielden (SP) specifically probe NtQueryObject(DebugObject)
# to detect TitanHide/ScyllaHide; keep NtQueryObjectHook=0 while enabling full PEB/Nt/timing/DLL stealth.
_VMP_SP_OVERRIDES = {
    **_STEALTH_OVERRIDES,
    'NtQueryObjectHook': 0,
    'BreakOnTLS': 1,
}

PROFILE_OVERRIDES = {
    'scyllahide-thread-context': None,
    'scyllahide-standard': _STANDARD_OVERRIDES,
    'scyllahide-protector-stealth': _STEALTH_OVERRIDES,
    'scyllahide-vmp-sp': _VMP_SP_OVERRIDES,
}


def build_profile_ini(profile=PROFILE, pinned_ini_bytes=None):
    """Return deterministic (ini_bytes, enabled_options) for a supported typed profile."""
    if profile not in PROFILE_OVERRIDES:
        raise ValueError(f'Unsupported ScyllaHide profile: {profile}')
    overrides = PROFILE_OVERRIDES[profile]
    if overrides is None:
        if pinned_ini_bytes is None:
            raise ValueError('Pinned scylla_hide.ini bytes are required for scyllahide-thread-context')
        enabled = [k for k, v in _BASE_INI_DEFAULTS if v == 1]
        return pinned_ini_bytes, enabled
    section = f'IG5-{profile.removeprefix("scyllahide-")}'
    lines = ['[SETTINGS]', f'CurrentProfile={section}', f'[{section}]']
    enabled = []
    for key, default_val in _BASE_INI_DEFAULTS:
        val = int(overrides.get(key, default_val))
        lines.append(f'{key}={val}')
        if val == 1:
            enabled.append(key)
    ini_bytes = ('\r\n'.join(lines) + '\r\n').encode('ascii')
    return ini_bytes, enabled


def kernel_anti_debug_plan(mode):
    """Advisory L2/L3 kernel/hypervisor anti-debug plan for isolated authorized VM guests.

    Never loads a driver or modifies host OS settings. Documents exact guest-side commands
    (e.g. TitanHideOptions FFFFFFF7 for VMP 3.9.5+ NtQueryObject evasion).
    """
    plans = {
        'titanhide-vmp': {
            'layer': 'L2-kernel-guest-byo',
            'driver': 'TitanHide',
            'x64dbgCommands': ['TitanHideOptions FFFFFFF7'],
            'vmpObjectHookDisabled': True,
            'notes': 'Disables HideDebugObject (bit 3) so VMP 3.9.5+ NtQueryObject probes do not flag TitanHide.',
        },
        'titanhide-default': {
            'layer': 'L2-kernel-guest-byo',
            'driver': 'TitanHide',
            'x64dbgCommands': ['TitanHideOptions FFFFFFFF'],
            'vmpObjectHookDisabled': False,
            'notes': 'All standard TitanHide kernel hooks enabled inside isolated VM guest.',
        },
        'hyperhide': {
            'layer': 'L2-hypervisor-guest-byo',
            'driver': 'HyperHide',
            'x64dbgCommands': [],
            'vmpObjectHookDisabled': True,
            'notes': 'Hypervisor-assisted anti-anti-debug (KUserSharedData + thread freeze hiding) in isolated VM guest.',
        },
        'hyperdbg-ept': {
            'layer': 'L3-hypervisor-byo',
            'driver': 'HyperDbg',
            'x64dbgCommands': [],
            'vmpObjectHookDisabled': True,
            'notes': 'VT-x/EPT invisible hidden hooks; defeats CRC checks, DR0-DR7 scans, direct syscalls, and RDTSC timing.',
        },
    }
    if mode not in plans:
        raise ValueError(f'Unsupported kernel anti-debug plan: {mode}')
    return {'mode': mode, 'driverLoadedByIG5': False, 'hostSecurityModified': False, **plans[mode]}


def load_bundle(root=None):
    root = Path(root) if root is not None else Path(__file__).resolve().parents[2] / 'runtimes/scyllahide'
    if root.resolve() != root.absolute(): raise ValueError('ScyllaHide runtime must be a physical directory')
    inventory = root / 'ig5-manifest.json'
    if inventory.resolve() != inventory.absolute() or not inventory.is_file() or inventory.stat().st_size > 16384:
        raise ValueError('ScyllaHide inventory is missing/linked/oversized')
    data = inventory.read_bytes()
    if hashlib.sha256(data).hexdigest() != MANIFEST_SHA256: raise ValueError('Pinned ScyllaHide inventory changed')
    manifest = json.loads(data)
    if manifest['schema'] != 'ig5.scyllahide-runtime.v1' or manifest['profile'] != 'IG5-thread-context': raise ValueError('ScyllaHide profile differs')
    files = {}
    for row in manifest['files']:
        if row['path'] not in ('InjectorCLIx64.exe', 'HookLibraryx64.dll', 'scylla_hide.ini', 'LICENSE'): raise ValueError('Unexpected ScyllaHide file')
        p = root / row['path']
        if p.resolve() != p.absolute() or not p.is_file() or p.stat().st_size > 8 * 1024 * 1024: raise ValueError('ScyllaHide asset is missing/linked/oversized')
        blob = p.read_bytes()
        if len(blob) != row['bytes'] or hashlib.sha256(blob).hexdigest() != row['sha256']: raise ValueError('ScyllaHide asset hash differs')
        files[row['path']] = blob
    if len(files) != 4: raise ValueError('Incomplete ScyllaHide runtime')
    return manifest, files


def verify_owned(adapter, before, RpcError):
    if adapter.target['bits'] != 64 or not adapter.job or not adapter.job.handle or before['state'] != 'suspended' or not before.get('pid'):
        raise RpcError('ESTATE', 'ScyllaHide requires a paused owned native x64 debuggee')
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [w.DWORD, w.BOOL, w.DWORD]; kernel.OpenProcess.restype = w.HANDLE
    kernel.IsProcessInJob.argtypes = [w.HANDLE, w.HANDLE, ctypes.POINTER(w.BOOL)]; kernel.IsProcessInJob.restype = w.BOOL
    kernel.CheckRemoteDebuggerPresent.argtypes = [w.HANDLE, ctypes.POINTER(w.BOOL)]; kernel.CheckRemoteDebuggerPresent.restype = w.BOOL
    kernel.CloseHandle.argtypes = [w.HANDLE]
    handle = kernel.OpenProcess(0x0400, False, before['pid'])  # QUERY_INFORMATION only
    if not handle: raise RpcError('ESTATE', 'Owned target could not be queried for ScyllaHide')
    try:
        owned, debugged = w.BOOL(), w.BOOL()
        if not kernel.IsProcessInJob(handle, adapter.job.handle, ctypes.byref(owned)) or not owned.value:
            raise RpcError('ESTATE', 'ScyllaHide target is outside the debugger cleanup job')
        if not kernel.CheckRemoteDebuggerPresent(handle, ctypes.byref(debugged)) or not debugged.value:
            raise RpcError('ESTATE', 'ScyllaHide target is not currently debugged')
        after = adapter.state()
        if any(after.get(k) != before.get(k) for k in ('state', 'pid', 'tid', 'runId', 'stopSeq', 'nativeRunEpoch')):
            raise RpcError('ESTATE', 'Owned pause changed before ScyllaHide')
    finally: kernel.CloseHandle(handle)


def apply_profile(adapter, bundle, RpcError, profile=PROFILE):
    manifest, files = bundle
    ini_bytes, enabled_options = build_profile_ini(profile, files.get('scylla_hide.ini'))
    before = adapter.state(); verify_owned(adapter, before, RpcError)
    directory = Path(tempfile.mkdtemp(prefix='scyllahide-', dir=adapter.state_root / 'sessions'))
    for name, data in files.items():
        payload = ini_bytes if name == 'scylla_hide.ini' else data
        with (directory / name).open('xb') as f: f.write(payload)
    log_path = directory / 'injection.log'; process = None
    started = time.monotonic()
    try:
        with log_path.open('xb') as log:
            process = subprocess.Popen([str(directory / 'InjectorCLIx64.exe'), 'pid:' + str(before['pid']),
                str(directory / 'HookLibraryx64.dll'), 'nowait'], cwd=directory, stdin=subprocess.DEVNULL,
                stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
            while process.poll() is None:
                adapter.check()
                if time.monotonic() - started > 20: raise RpcError('ETIMEDOUT', 'ScyllaHide sidecar exceeded 20 seconds')
                if log_path.stat().st_size > 65536: raise RpcError('EBACKEND', 'ScyllaHide log budget exceeded')
                time.sleep(0.025)
        data = log_path.read_bytes()
        if len(data) > 65536: raise RpcError('EBACKEND', 'ScyllaHide log budget exceeded')
        match = re.search(rb'Hook injection successful, image base ([0-9A-Fa-f]+)', data)
        if process.returncode != 0 or not match:
            raise RpcError('EBACKEND', 'ScyllaHide did not confirm hook installation', sidecarExitCode=process.returncode,
                logPath=str(log_path), logSha256=hashlib.sha256(data).hexdigest())
        verify_owned(adapter, before, RpcError)
        return {'profile': profile, 'source': 'x64dbg/ScyllaHide GPL-3.0 standalone sidecar',
            'revision': manifest['revision'], 'manifestSha256': MANIFEST_SHA256,
            'iniSha256': hashlib.sha256(ini_bytes).hexdigest(),
            'enabledOptions': enabled_options if profile != PROFILE else manifest['enabledOptions'],
            'installationConfirmedBySidecar': True,
            'perHookBehaviorVerified': False, 'remoteImageBase': hex(int(match[1], 16)),
            'nativeTargetEnvironmentModified': True, 'originalFileModified': False,
            'driverLoaded': False, 'systemSecuritySettingsModified': False, 'privilegesAdjusted': False,
            'processId': before['pid'], 'runId': before['runId'], 'stopSeq': before['stopSeq'],
            'logPath': str(log_path), 'logSha256': hashlib.sha256(data).hexdigest()}
    finally:
        if process and process.poll() is None:
            process.terminate()
            try: process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=3)
