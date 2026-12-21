"""Mandiant `capa`-inspired MITRE ATT&CK & MBC capability engine for IG5.

Pure-Python, zero-dependency, read-only static rule evaluator over evidence already
collected by `ig5_scan` (imports, dynamic API candidates, strings, crypto markers,
section entropy, CLR metadata, and compiler/packer fingerprints).
Every matched capability carries concrete evidence leads (E0/E1) rather than guesses.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from typing import Any


SCHEMA = 'ig5.capabilities.v1'

# Curated multi-feature ATT&CK & MBC capability rules
CAPA_RULES: tuple[dict[str, Any], ...] = (
    {
        'id': 'process-injection-classic',
        'name': 'Classic Process Injection (Allocate + Write + Remote Thread)',
        'namespace': 'host-interaction/process/inject',
        'attack': ['T1055.001'],
        'mbc': ['E1055'],
        'severity': 'high',
        'require': {'all_groups': [
            ['openprocess', 'ntopenprocess'],
            ['virtualallocex', 'ntallocatevirtualmemory'],
            ['writeprocessmemory', 'ntwritevirtualmemory'],
            ['createremotethread', 'createremotethreadex', 'ntcreatethreadex', 'rtlcreateuserthread'],
        ]},
    },
    {
        'id': 'process-hollowing',
        'name': 'Process Hollowing / Section Unmap & Context Hijack',
        'namespace': 'host-interaction/process/inject',
        'attack': ['T1055.012'],
        'mbc': ['E1055.012'],
        'severity': 'high',
        'require': {'min_groups': 3, 'groups': [
            ['createprocessa', 'createprocessw', 'createprocessinternalw'],
            ['ntunmapviewofsection', 'zwunmapviewofsection'],
            ['virtualallocex', 'ntallocatevirtualmemory', 'writeprocessmemory'],
            ['setthreadcontext', 'ntsetcontextthread', 'resumethread', 'ntresumethread'],
        ]},
    },
    {
        'id': 'apc-injection',
        'name': 'Asynchronous Procedure Call (APC) Injection',
        'namespace': 'host-interaction/process/inject',
        'attack': ['T1055.004'],
        'mbc': ['E1055.004'],
        'severity': 'high',
        'require': {'all_groups': [
            ['queueuserapc', 'ntqueueapcthread'],
            ['virtualallocex', 'writeprocessmemory', 'openprocess', 'openthread', 'resumethread'],
        ]},
    },
    {
        'id': 'reflective-rwx-loader',
        'name': 'Dynamic Executable Memory Allocation (Self-Injection / Unpacker)',
        'namespace': 'load-code/shellcode',
        'attack': ['T1620', 'T1027'],
        'mbc': ['B0032'],
        'severity': 'medium',
        'require': {'all_groups': [
            ['virtualalloc', 'virtualprotect', 'ntallocatevirtualmemory', 'ntprotectvirtualmemory', 'mmap', 'mprotect'],
        ], 'min_apis': 1},
    },
    {
        'id': 'dynamic-api-resolution',
        'name': 'Dynamic API Resolution (GetProcAddress / LoadLibrary)',
        'namespace': 'linking/runtime-linking',
        'attack': ['T1106'],
        'mbc': ['B0040'],
        'severity': 'low',
        'require': {'all_groups': [
            ['loadlibrarya', 'loadlibraryw', 'loadlibraryexa', 'loadlibraryexw', 'getmodulehandlea', 'getmodulehandlew', 'ldrloaddll', 'dlopen'],
            ['getprocaddress', 'ldrgetprocedureaddress', 'dlsym'],
        ]},
    },
    {
        'id': 'anti-debug-api',
        'name': 'Anti-Debugging Detection via OS APIs',
        'namespace': 'anti-analysis/anti-debugging',
        'attack': ['T1622'],
        'mbc': ['B0001'],
        'severity': 'medium',
        'require': {'any_api': [
            'isdebuggerpresent', 'checkremotedebuggerpresent', 'ntqueryinformationprocess',
            'ntsetinformationthread', 'outputdebugstringa', 'outputdebugstringw',
            'unhandledexceptionfilter', 'setunhandledexceptionfilter', 'ptrace',
        ]},
    },
    {
        'id': 'anti-vm-sandbox-strings',
        'name': 'Anti-VM / Sandbox Environment Artifact Checks',
        'namespace': 'anti-analysis/anti-vm',
        'attack': ['T1497.001'],
        'mbc': ['B0009'],
        'severity': 'medium',
        'require': {'min_strings': 2, 'strings': [
            'vmware', 'virtualbox', 'vboxservice', 'vboxguest', 'qemu', 'sbiedll',
            'sandboxie', 'wireshark', 'procmon', 'x64dbg', 'ollydbg', 'fiddler',
        ]},
    },
    {
        'id': 'timing-evasion',
        'name': 'Timing / Sleep-Based Evasion',
        'namespace': 'anti-analysis/anti-debugging',
        'attack': ['T1497.003'],
        'mbc': ['B0003'],
        'severity': 'low',
        'require': {'min_apis': 2, 'any_api': [
            'gettickcount', 'gettickcount64', 'queryperformancecounter', 'sleep', 'sleepex', 'ntdelayexecution',
        ]},
    },
    {
        'id': 'amsi-etw-evasion',
        'name': 'AMSI / ETW Telemetry Patching Indicators',
        'namespace': 'defense-evasion/tampering',
        'attack': ['T1562.001'],
        'mbc': ['F0004'],
        'severity': 'high',
        'require': {'any_string': ['amsiscanbuffer', 'amsi.dll', 'etweventwrite', 'nttraceevent']},
    },
    {
        'id': 'command-execution',
        'name': 'Command & Process Execution',
        'namespace': 'host-interaction/process/create',
        'attack': ['T1059'],
        'mbc': ['E1059'],
        'severity': 'medium',
        'require': {'any_api': [
            'createprocessa', 'createprocessw', 'shellexecutea', 'shellexecutew', 'shellexecuteexa',
            'shellexecuteexw', 'winexec', 'system', 'popen', 'execve', 'posix_spawn',
        ]},
    },
    {
        'id': 'registry-persistence',
        'name': 'Windows Registry Persistence (Run / RunOnce)',
        'namespace': 'persistence/registry/run',
        'attack': ['T1547.001'],
        'mbc': ['F0012'],
        'severity': 'high',
        'require': {'all_groups': [
            ['regsetvalueexa', 'regsetvalueexw', 'regcreatekeyexa', 'regcreatekeyexw', 'ntsetvaluekey'],
        ], 'any_string': ['currentversion\\run', 'currentversion\\runonce', 'winlogon']},
    },
    {
        'id': 'service-persistence',
        'name': 'Windows Service Installation / Control',
        'namespace': 'persistence/service',
        'attack': ['T1543.003'],
        'mbc': ['F0011'],
        'severity': 'high',
        'require': {'all_groups': [
            ['openscmanagera', 'openscmanagerw'],
            ['createservicea', 'createservicew', 'startservicea', 'startservicew', 'changeserviceconfiga'],
        ]},
    },
    {
        'id': 'scheduled-task-persistence',
        'name': 'Scheduled Task Persistence Indicators',
        'namespace': 'persistence/scheduled-task',
        'attack': ['T1053.005'],
        'mbc': ['F0012'],
        'severity': 'medium',
        'require': {'any_string': ['schtasks', 'taskscheduler', '/etc/cron', 'crontab', 'launchagents']},
    },
    {
        'id': 'privilege-token-manipulation',
        'name': 'Access Token / Privilege Escalation APIs',
        'namespace': 'host-interaction/privilege',
        'attack': ['T1134'],
        'mbc': ['E1134'],
        'severity': 'medium',
        'require': {'min_apis': 2, 'any_api': [
            'openprocesstoken', 'adjusttokenprivileges', 'lookupprivilegevaluea',
            'lookupprivilegevaluew', 'impersonateloggedonuser', 'duplicatetokenex',
        ]},
    },
    {
        'id': 'credential-dpapi-vault',
        'name': 'DPAPI / Windows Credential Store Access',
        'namespace': 'collection/credentials',
        'attack': ['T1555'],
        'mbc': ['E1555'],
        'severity': 'high',
        'require': {'any_api': [
            'cryptunprotectdata', 'cryptprotectdata', 'credenumeratea', 'credenumeratew',
            'credreada', 'credreadw', 'lsaretrieveprivatedata',
        ]},
    },
    {
        'id': 'keylogging-hooks',
        'name': 'Input Capture / Keylogging Hooks',
        'namespace': 'collection/keylog',
        'attack': ['T1056.001'],
        'mbc': ['F0002'],
        'severity': 'high',
        'require': {'any_api': [
            'setwindowshookexa', 'setwindowshookexw', 'getasynckeystate', 'getkeystate', 'registerrawinputdevices',
        ]},
    },
    {
        'id': 'screen-clipboard-capture',
        'name': 'Screen or Clipboard Capture',
        'namespace': 'collection/screenshot',
        'attack': ['T1113', 'T1115'],
        'mbc': ['E1113'],
        'severity': 'medium',
        'require': {'any_api': ['bitblt', 'getclipboarddata', 'getdc', 'createcompatiblebitmap'], 'min_apis': 2},
    },
    {
        'id': 'http-c2-client',
        'name': 'HTTP / HTTPS Network Client Communication',
        'namespace': 'communication/http/client',
        'attack': ['T1071.001'],
        'mbc': ['C0002'],
        'severity': 'medium',
        'require': {'any_api': [
            'winhttpopen', 'winhttpconnect', 'winhttpsendrequest',
            'internetopena', 'internetopenw', 'internetopenurla', 'internetopenurlw',
            'httpopenrequesta', 'httpopenrequestw', 'httpsendrequesta', 'httpsendrequestw',
            'urldownloadtofilea', 'urldownloadtofilew', 'curl_easy_perform',
        ]},
    },
    {
        'id': 'raw-socket-comms',
        'name': 'Raw TCP/UDP Socket Networking',
        'namespace': 'communication/socket',
        'attack': ['T1095'],
        'mbc': ['C0001'],
        'severity': 'low',
        'require': {'min_apis': 2, 'any_api': [
            'wsastartup', 'socket', 'wsasocketa', 'wsasocketw', 'connect', 'send', 'recv', 'wsasend', 'wsarecv', 'bind', 'listen',
        ]},
    },
    {
        'id': 'dns-resolution',
        'name': 'DNS Query / Hostname Resolution',
        'namespace': 'communication/dns',
        'attack': ['T1071.004'],
        'mbc': ['C0011'],
        'severity': 'low',
        'require': {'any_api': ['dnsquery_a', 'dnsquery_w', 'getaddrinfo', 'gethostbyname']},
    },
    {
        'id': 'named-pipe-ipc',
        'name': 'Named Pipe Inter-Process Communication',
        'namespace': 'communication/named-pipe',
        'attack': ['T1559'],
        'mbc': ['C0003'],
        'severity': 'low',
        'require': {'any_api': ['createnamedpipea', 'createnamedpipew', 'connectnamedpipe', 'waitnamedpipea', 'waitnamedpipew']},
    },
    {
        'id': 'crypto-aes-embedded',
        'name': 'Embedded AES Cryptographic Tables (S-box)',
        'namespace': 'data-manipulation/encryption/aes',
        'attack': ['T1027', 'T1573.001'],
        'mbc': ['C0027'],
        'severity': 'medium',
        'require': {'crypto_marker_prefix': ['AES S-box', 'AES inverse S-box']},
    },
    {
        'id': 'crypto-hash-constants',
        'name': 'Embedded Cryptographic Hash Constants (SHA-256 / SHA-512 / MD5)',
        'namespace': 'data-manipulation/hashing',
        'attack': ['T1027'],
        'mbc': ['C0029'],
        'severity': 'low',
        'require': {'crypto_marker_prefix': ['SHA-256', 'SHA-512', 'MD5', 'Shared MD5/SHA-1']},
    },
    {
        'id': 'crypto-os-api',
        'name': 'OS Cryptographic API Usage (CNG / CryptoAPI / OpenSSL)',
        'namespace': 'data-manipulation/encryption',
        'attack': ['T1573'],
        'mbc': ['C0027'],
        'severity': 'low',
        'require': {'any_api': [
            'bcryptencrypt', 'bcryptdecrypt', 'bcryptgeneratesymmetrickey', 'bcryptcreatehash',
            'cryptencrypt', 'cryptdecrypt', 'cryptderivekey', 'cryptcreatehash', 'crypthashdata',
            'evp_encryptinit_ex', 'evp_decryptinit_ex', 'aes_set_encrypt_key',
        ]},
    },
    {
        'id': 'file-enumeration-mass-ops',
        'name': 'Recursive File Enumeration & File I/O',
        'namespace': 'host-interaction/file-system/enumerate',
        'attack': ['T1083'],
        'mbc': ['E1083'],
        'severity': 'low',
        'require': {'all_groups': [
            ['findfirstfilea', 'findfirstfilew', 'findfirstfileexa', 'findfirstfileexw', 'opendir'],
            ['findnextfilea', 'findnextfilew', 'readdir'],
        ]},
    },
    {
        'id': 'process-enumeration',
        'name': 'Running Process / Module Enumeration',
        'namespace': 'host-interaction/process/list',
        'attack': ['T1057'],
        'mbc': ['E1057'],
        'severity': 'low',
        'require': {'any_api': [
            'createtoolhelp32snapshot', 'process32first', 'process32firstw', 'process32next', 'process32nextw',
            'enumprocesses', 'ntquerysysteminformation',
        ]},
    },
    {
        'id': 'high-entropy-packed',
        'name': 'High-Entropy Segment / Possible Packing or Embedded Ciphertext',
        'namespace': 'anti-analysis/packer',
        'attack': ['T1027.002'],
        'mbc': ['F0001'],
        'severity': 'medium',
        'require': {'high_entropy_segment': True},
    },
    {
        'id': 'dotnet-clr-assembly',
        'name': '.NET CLR Managed Assembly Metadata Present',
        'namespace': 'runtime/dotnet',
        'attack': [],
        'mbc': [],
        'severity': 'info',
        'require': {'has_clr': True},
    },
)


def _norm_api(name: str) -> str:
    n = str(name or '').strip()
    if '!' in n:
        n = n.split('!', 1)[1]
    return n.lower()


def evaluate_capabilities(
    *,
    imports: list[dict] | None = None,
    dynamic_apis: list[dict] | None = None,
    strings: list[str] | None = None,
    crypto_markers: list[dict] | None = None,
    entropies: list[dict] | None = None,
    clr_metadata: dict | None = None,
) -> dict[str, Any]:
    """Evaluate MITRE ATT&CK / MBC capability rules over static scan evidence."""
    api_set: set[str] = set()
    for row in (imports or []):
        name = _norm_api(row.get('api') or row.get('name') or '')
        if name:
            api_set.add(name)
    for row in (dynamic_apis or []):
        name = _norm_api(row.get('api') or '')
        if name:
            api_set.add(name)

    lower_strings = [str(s).lower() for s in (strings or []) if s]
    marker_names = [str(m.get('name') or '') for m in (crypto_markers or [])]
    high_entropy_segs = [
        {'name': e.get('name'), 'entropy': e.get('entropy'), 'size': e.get('size')}
        for e in (entropies or [])
        if e.get('flag') is True
    ]

    matches = []
    attack_ids: set[str] = set()
    mbc_ids: set[str] = set()

    for rule in CAPA_RULES:
        req = rule['require']
        evidence: dict[str, list[Any]] = {}
        ok = True

        if 'all_groups' in req:
            matched_groups = []
            for grp in req['all_groups']:
                hits = sorted(a for a in grp if a in api_set)
                if not hits:
                    ok = False
                    break
                matched_groups.append(hits)
            if ok:
                evidence['apiGroups'] = matched_groups

        if ok and 'min_groups' in req:
            matched_groups = []
            for grp in req['groups']:
                hits = sorted(a for a in grp if a in api_set)
                if hits:
                    matched_groups.append(hits)
            if len(matched_groups) < int(req['min_groups']):
                ok = False
            else:
                evidence['apiGroups'] = matched_groups

        if ok and 'any_api' in req:
            hits = sorted(a for a in req['any_api'] if a in api_set)
            min_n = int(req.get('min_apis', 1))
            if len(hits) < min_n:
                ok = False
            else:
                evidence['apis'] = hits

        if ok and 'any_string' in req:
            hits = [needle for needle in req['any_string'] if any(needle in s for s in lower_strings)]
            if not hits:
                ok = False
            else:
                evidence['strings'] = hits

        if ok and 'strings' in req and 'min_strings' in req:
            hits = [needle for needle in req['strings'] if any(needle in s for s in lower_strings)]
            if len(hits) < int(req['min_strings']):
                ok = False
            else:
                evidence['strings'] = hits

        if ok and 'crypto_marker_prefix' in req:
            hits = sorted({m for m in marker_names if any(m.startswith(p) for p in req['crypto_marker_prefix'])})
            if not hits:
                ok = False
            else:
                evidence['cryptoMarkers'] = hits

        if ok and req.get('high_entropy_segment'):
            if not high_entropy_segs:
                ok = False
            else:
                evidence['highEntropySegments'] = high_entropy_segs[:8]

        if ok and req.get('has_clr'):
            if clr_metadata is None:
                ok = False
            else:
                evidence['clrVersion'] = [clr_metadata.get('runtimeVersion', 'unknown')]

        if ok:
            attack_ids.update(rule['attack'])
            mbc_ids.update(rule['mbc'])
            matches.append({
                'id': rule['id'],
                'name': rule['name'],
                'namespace': rule['namespace'],
                'attack': rule['attack'],
                'mbc': rule['mbc'],
                'severity': rule['severity'],
                'evidence': evidence,
            })

    return {
        'schema': SCHEMA,
        'engine': 'ig5-capa-builtin-v1',
        'rulesEvaluated': len(CAPA_RULES),
        'matchedCount': len(matches),
        'attackTechniques': sorted(attack_ids),
        'mbcBehaviors': sorted(mbc_ids),
        'matches': matches,
        'evidenceLevel': 'E0-static-capability-leads',
    }


def probe_external_capa(target_path: str, timeout: int = 30) -> dict[str, Any] | None:
    """Optionally invoke installed Mandiant `capa -j` CLI if present on PATH."""
    capa_exe = shutil.which('capa')
    if not capa_exe:
        return None
    try:
        run = subprocess.run([capa_exe, '-j', target_path], capture_output=True, text=True, timeout=timeout)
        if run.returncode == 0 and run.stdout.strip():
            data = json.loads(run.stdout)
            rules = data.get('rules') or {}
            return {'engine': 'mandiant-capa-cli', 'matchedCount': len(rules), 'ruleNames': sorted(rules.keys())[:128]}
    except Exception:
        return None
    return None
