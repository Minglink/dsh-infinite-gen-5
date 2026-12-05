"""Portable CPU-only execution over MemoryImage; no native process, imports, TLS or OS."""
import os
import sys
import time
from memory_image import MemoryImage, MEMORY_BUDGET, PAGE_SIZE, PERM_READ, PERM_WRITE, integer, page_range


WRITE_TRACE_BYTES, WRITE_TRACE_RANGES, WRITE_TRACE_RANGE_BYTES = 16 << 20, 256, 1 << 20

# Optional lightweight Windows user-mode environment (TEB/PEB/WinAPI stubs) for
# emulating packed/obfuscated stubs, anti-debug checks, and SP/VMP IAT trampolines.
_WIN_TEB_BASE = 0x7FF00000
_WIN_PEB_BASE = 0x7FF02000
_WIN_STUB_BASE = 0x7FFE0000
_WIN_HEAP_BASE = 0x60000000
_WIN_API_OFFSETS = {
    'IsDebuggerPresent': 0x00,
    'GetTickCount': 0x10,
    'GetTickCount64': 0x20,
    'GetProcessHeap': 0x30,
    'VirtualAlloc': 0x40,
    'VirtualProtect': 0x50,
}


def emulate_image(image, params):
    if not isinstance(image, MemoryImage):
        raise ValueError('a validated MemoryImage is required')
    bits, arch = image.bits, image.arch
    default_abi = 'aapcs64' if arch == 'arm64' else ('win64' if bits == 64 else 'cdecl')
    abi = str(params.get('abi') or default_abi)
    supported = ('aapcs64',) if arch == 'arm64' else (('win64', 'sysv64') if bits == 64 else ('cdecl', 'stdcall'))
    if abi not in supported:
        raise ValueError('unsupported ABI for target architecture and bitness')
    args = params.get('args') or []
    if not isinstance(args, list) or len(args) > 32:
        raise ValueError('args must be an array of at most 32 integers')
    args = [integer(value, 'argument') for value in args]
    allowed_regs = ([f'x{i}' for i in range(30)] if arch == 'arm64' else
                    ('rax rbx rcx rdx rsi rdi rbp r8 r9 r10 r11 r12 r13 r14 r15' if bits == 64 else 'eax ebx ecx edx esi edi ebp').split())
    initial = params.get('registers') or {}
    if not isinstance(initial, dict):
        raise ValueError('registers must be an object')
    initial = {str(name).lower(): integer(value, 'register') for name, value in initial.items()}
    if any(name not in allowed_regs for name in initial):
        raise ValueError('unsupported initial register')
    if any(not 0 <= value < (1 << bits) for value in args + list(initial.values())):
        raise ValueError('argument or register does not fit target width')
    trace_writes = params.get('trace_writes', False)
    if not isinstance(trace_writes, bool):
        raise ValueError('trace_writes must be a boolean')
    windows_env = bool(params.get('windows_env', False))
    allow_smc = bool(params.get('allow_smc', False))
    max_instructions = max(1, min(integer(params.get('max_instructions') or 100000), 1000000))
    timeout_ms = max(1, min(integer(params.get('timeout_ms') or 1000), 10000))
    memory, captures = params.get('memory') or [], params.get('capture') or []
    if not isinstance(memory, list) or len(memory) > 32:
        raise ValueError('memory must contain at most 32 buffers')
    if not isinstance(captures, list) or len(captures) > 32:
        raise ValueError('capture must contain at most 32 memory ranges')
    buffers, requests, pages = [], [], set(image.pages)
    permissions = dict(image.page_permissions)
    for item in memory:
        if not isinstance(item, dict):
            raise ValueError('invalid memory buffer')
        address = integer(item['ea'])
        payload = item.get('hex', '')
        if not isinstance(payload, str) or len(payload) > 3 * 65536 or len(''.join(payload.split())) > 2 * 65536:
            raise ValueError('encoded memory payload exceeds 65536-byte limit')
        data = bytes.fromhex(payload)
        if not 1 <= len(data) <= 65536:
            raise ValueError('memory payload must contain 1..65536 bytes')
        buffer_pages = page_range(address, len(data), bits)
        pages.update(buffer_pages)
        for page in buffer_pages:
            # User buffers initialize copied memory, but must not grant write
            # or execute permission to a pre-existing engine page.
            permissions.setdefault(page, PERM_READ | PERM_WRITE)
        buffers.append((address, data))
    for item in captures:
        if not isinstance(item, dict):
            raise ValueError('invalid memory capture')
        address, size = integer(item['ea']), integer(item.get('size') or 64)
        if not 1 <= size <= 65536:
            raise ValueError('capture size must be 1..65536 bytes')
        page_range(address, size, bits)
        requests.append((address, size))
    stack_base, stack_size = (0x700000000000 if bits == 64 else 0x70000000), 0x100000
    sentinel = stack_base - PAGE_SIZE
    stack_pages = set(page_range(sentinel, stack_size + PAGE_SIZE, bits))
    if pages & stack_pages:
        raise ValueError('synthetic stack collides with target memory')
    pages.update(stack_pages)
    permissions.update({page: PERM_READ | PERM_WRITE for page in stack_pages})
    # emu_start's end address is checked before fetching a return instruction.
    permissions[sentinel] = 0
    if len(pages) * PAGE_SIZE > MEMORY_BUDGET:
        raise ValueError('emulation memory budget exceeded (64 MiB)')
    vendor = os.path.join(os.path.dirname(__file__), 'vendor')
    if vendor not in sys.path:
        sys.path.insert(0, vendor)
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_ARCH_ARM64, UC_MODE_32, UC_MODE_64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE, UC_QUERY_TIMEOUT, UC_HOOK_INSN, UC_HOOK_INTR, UC_MEM_READ_PROT, UC_MEM_WRITE_PROT, UC_MEM_FETCH_PROT, UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED
    if arch == 'arm64':
        import unicorn.arm64_const as regs
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        register = lambda name: getattr(regs, 'UC_ARM64_REG_' + name.upper())
        sp_reg, ip_reg, result_reg = regs.UC_ARM64_REG_SP, regs.UC_ARM64_REG_PC, regs.UC_ARM64_REG_X0
        arg_registers = tuple(f'x{i}' for i in range(8))
        sp = stack_base + stack_size - 0x2000
        mu.reg_write(regs.UC_ARM64_REG_LR, sentinel)
    else:
        import unicorn.x86_const as regs
        mu = Uc(UC_ARCH_X86, UC_MODE_64 if bits == 64 else UC_MODE_32)
        register = lambda name: getattr(regs, 'UC_X86_REG_' + name.upper())
        sp_reg = regs.UC_X86_REG_RSP if bits == 64 else regs.UC_X86_REG_ESP
        ip_reg = regs.UC_X86_REG_RIP if bits == 64 else regs.UC_X86_REG_EIP
        result_reg = regs.UC_X86_REG_RAX if bits == 64 else regs.UC_X86_REG_EAX
        arg_registers = ('rcx', 'rdx', 'r8', 'r9') if abi == 'win64' else (('rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9') if abi == 'sysv64' else ())
        sp = stack_base + stack_size - (0x2008 if bits == 64 else 0x1004)
    for page in sorted(pages):
        mu.mem_map(page, PAGE_SIZE, PERM_READ | PERM_WRITE)
    zero_filled = 0
    for address, data, missing in image.chunks():
        if data is not None:
            mu.mem_write(address, data)
        zero_filled += missing
    if arch == 'x86':
        mu.mem_write(sp, sentinel.to_bytes(bits // 8, 'little'))
    for index, value in enumerate(args):
        if index < len(arg_registers):
            mu.reg_write(register(arg_registers[index]), value)
        else:
            slot = sp + (0 if arch == 'arm64' else bits // 8) + (32 if abi == 'win64' else 0) + (index - len(arg_registers)) * (bits // 8)
            mu.mem_write(slot, value.to_bytes(bits // 8, 'little'))
    mu.reg_write(sp_reg, sp)
    for name, value in initial.items():
        mu.reg_write(register(name), value)
    for address, data in buffers:
        mu.mem_write(address, data)
    # Protect only after engine snapshots, synthetic stack and user buffers
    # have been initialized. Coalesce equal adjacent pages into bounded runs.
    if allow_smc:
        for page in list(permissions):
            if page != sentinel and permissions[page] != 0:
                permissions[page] = permissions[page] | PERM_WRITE
    ordered_pages = sorted(pages)
    first = previous = ordered_pages[0]
    permission = permissions[first]
    for page in ordered_pages[1:]:
        if page == previous + PAGE_SIZE and permissions[page] == permission:
            previous = page
            continue
        mu.mem_protect(first, previous - first + PAGE_SIZE, permission)
        first = previous = page
        permission = permissions[page]
    mu.mem_protect(first, previous - first + PAGE_SIZE, permission)
    win_env_info = None
    win_api_calls = []
    win_heap_cursor = [_WIN_HEAP_BASE]
    if windows_env and arch == 'x86':
        from memory_image import PERM_EXEC
        for base in (_WIN_TEB_BASE, _WIN_PEB_BASE):
            mu.mem_map(base, PAGE_SIZE, PERM_READ | PERM_WRITE)
        mu.mem_map(_WIN_STUB_BASE, PAGE_SIZE, PERM_READ | PERM_EXEC)
        # Populate minimal TEB -> PEB pointer (x64 gs:[0x60], x86 fs:[0x30]) with BeingDebugged=0, NtGlobalFlag=0
        if bits == 64:
            mu.mem_write(_WIN_TEB_BASE + 0x30, _WIN_TEB_BASE.to_bytes(8, 'little'))
            mu.mem_write(_WIN_TEB_BASE + 0x60, _WIN_PEB_BASE.to_bytes(8, 'little'))
            mu.reg_write(regs.UC_X86_REG_GS_BASE, _WIN_TEB_BASE)
        else:
            mu.mem_write(_WIN_TEB_BASE + 0x18, _WIN_TEB_BASE.to_bytes(4, 'little'))
            mu.mem_write(_WIN_TEB_BASE + 0x30, _WIN_PEB_BASE.to_bytes(4, 'little'))
            mu.reg_write(regs.UC_X86_REG_FS_BASE, _WIN_TEB_BASE)
        # Write RET (0xC3) stubs at _WIN_STUB_BASE + offset and hook execution
        stub_addr_to_name = {}
        for api_name, off in _WIN_API_OFFSETS.items():
            addr = _WIN_STUB_BASE + off
            mu.mem_write(addr, b'\xc3')
            stub_addr_to_name[addr] = api_name
        def on_win_stub(uc, address, size, _):
            api = stub_addr_to_name.get(address)
            if not api:
                return
            ret_val = 0
            if api == 'IsDebuggerPresent':
                ret_val = 0
            elif api in ('GetTickCount', 'GetTickCount64'):
                ret_val = 0x10000
            elif api == 'GetProcessHeap':
                ret_val = _WIN_HEAP_BASE
            elif api == 'VirtualAlloc':
                req_size = uc.reg_read(regs.UC_X86_REG_RDX if bits == 64 else regs.UC_X86_REG_EDX) or PAGE_SIZE
                alloc_size = ((int(req_size) + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE
                alloc_size = min(max(alloc_size, PAGE_SIZE), 4 * 1024 * 1024)
                alloc_addr = win_heap_cursor[0]
                uc.mem_map(alloc_addr, alloc_size, PERM_READ | PERM_WRITE | PERM_EXEC)
                win_heap_cursor[0] += alloc_size + PAGE_SIZE
                ret_val = alloc_addr
            elif api == 'VirtualProtect':
                ret_val = 1
            uc.reg_write(result_reg, ret_val)
            win_api_calls.append({'api': api, 'ea': hex(address), 'returnValue': hex(ret_val)})
        mu.hook_add(UC_HOOK_CODE, on_win_stub, begin=_WIN_STUB_BASE, end=_WIN_STUB_BASE + PAGE_SIZE - 1)
        win_env_info = {
            'tebBase': hex(_WIN_TEB_BASE),
            'pebBase': hex(_WIN_PEB_BASE),
            'beingDebugged': 0,
            'ntGlobalFlag': 0,
            'apiStubs': {k: hex(_WIN_STUB_BASE + v) for k, v in _WIN_API_OFFSETS.items()},
        }
    state = {'instructions': 0, 'fault': None, 'last_address': None, 'last_size': 0, 'system': None}
    def trace(uc, address, size, _):
        state['instructions'] += 1
        state['last_address'], state['last_size'] = address, size
    def invalid(uc, access, address, size, value, _):
        access_types = {UC_MEM_READ_PROT: 'read', UC_MEM_WRITE_PROT: 'write', UC_MEM_FETCH_PROT: 'execute',
                        UC_MEM_READ_UNMAPPED: 'read', UC_MEM_WRITE_UNMAPPED: 'write', UC_MEM_FETCH_UNMAPPED: 'execute'}
        protection = access in (UC_MEM_READ_PROT, UC_MEM_WRITE_PROT, UC_MEM_FETCH_PROT)
        state['fault'] = {'access': access, 'accessType': access_types.get(access, 'unknown'),
                          'kind': 'protection' if protection else 'unmapped',
                          'ea': hex(address), 'size': size,
                          'permissions': permissions.get(address & ~(PAGE_SIZE - 1))}
        return False
    mu.hook_add(UC_HOOK_CODE, trace)
    mu.hook_add(UC_HOOK_MEM_INVALID, invalid)
    # Optional write trace: the first-seen original byte of every written address outside the synthetic stack.
    # The hook runs before the write, so the bytes read here are the previous contents.
    originals, write_overflow = {}, [False]
    def on_write(uc, access, address, size, value, _):
        if sentinel <= address < stack_base + stack_size:
            return
        if len(originals) + size > WRITE_TRACE_BYTES:
            write_overflow[0] = True
            return
        previous = bytes(uc.mem_read(address, size))
        for offset in range(size):
            originals.setdefault(address + offset, previous[offset])
    if trace_writes:
        mu.hook_add(UC_HOOK_MEM_WRITE, on_write)
    def stop_system(uc, instruction):
        state['system'] = {'instruction': instruction, 'ea': hex(uc.reg_read(ip_reg))}
        uc.emu_stop()
    def interrupt(uc, number, _):
        stop_system(uc, 'interrupt-' + str(number))
    mu.hook_add(UC_HOOK_INTR, interrupt)
    if arch == 'x86':
        for instruction, name in ((regs.UC_X86_INS_SYSCALL, 'syscall'), (regs.UC_X86_INS_SYSENTER, 'sysenter')):
            mu.hook_add(UC_HOOK_INSN, lambda uc, label: stop_system(uc, label), name, 1, 0, instruction)
    started, error = time.monotonic(), None
    try:
        mu.emu_start(image.entry, sentinel, timeout=timeout_ms * 1000, count=max_instructions)
    except UcError as exc:
        error = str(exc)
    ip = mu.reg_read(ip_reg)
    returned = ip == sentinel
    timed_out = bool(mu.query(UC_QUERY_TIMEOUT))
    halted = arch == 'x86' and state['last_size'] == 1 and state['last_address'] is not None and bytes(mu.mem_read(state['last_address'], 1)) == b'\xf4'
    fault_reason = 'memory-protection' if state['fault'] and state['fault']['kind'] == 'protection' else 'unmapped-memory'
    reason = 'unsupported-system' if state['system'] else ('returned' if returned else (fault_reason if state['fault'] else ('emulator-error' if error else ('timeout' if timed_out else ('halt' if halted else ('instruction-limit' if state['instructions'] >= max_instructions else 'cpu-stopped'))))))
    result_memory = []
    for address, size in requests:
        try:
            result_memory.append({'ea': hex(address), 'size': size, 'hex': bytes(mu.mem_read(address, size)).hex()})
        except UcError as exc:
            result_memory.append({'ea': hex(address), 'error': str(exc)})
    traced = {}
    if trace_writes:
        ranges, start, last = [], None, None
        for address in sorted(originals):
            if start is not None and address == last + 1:
                last = address
                continue
            if start is not None:
                ranges.append((start, last + 1))
            start = last = address
        if start is not None:
            ranges.append((start, last + 1))
        writes = []
        for first, end in ranges[:WRITE_TRACE_RANGES]:
            end = min(end, first + WRITE_TRACE_RANGE_BYTES)
            writes.append({'ea': hex(first), 'size': end - first, 'before': bytes(originals[a] for a in range(first, end)).hex(),
                           'after': bytes(mu.mem_read(first, end - first)).hex()})
        traced = {'writes': writes, 'writesTruncated': write_overflow[0] or len(ranges) > WRITE_TRACE_RANGES
                  or any(end - first > WRITE_TRACE_RANGE_BYTES for first, end in ranges[:WRITE_TRACE_RANGES])}
    limitations = ['CPU and copied memory only; no OS APIs, TLS setup, or imported function emulation',
                   'Permissions use 4096-byte pages; byte-disjoint regions sharing a page use their permission union']
    if image.unknown_permission_regions:
        limitations.append('Unknown engine permissions use compatible RWX pages; those pages do not reproduce target protection')
    return {'ok': returned and not state['system'], 'engine': 'Unicorn', 'isolated': True, 'sourceEngine': image.source,
            'ea': hex(image.entry), 'bits': bits, 'arch': arch, 'abi': abi, 'reason': reason,
            'return_value': hex(mu.reg_read(result_reg)), 'ip': hex(ip), 'instructions': state['instructions'],
            'elapsedMs': int((time.monotonic() - started) * 1000),
            'registers': {name: hex(mu.reg_read(register(name))) for name in allowed_regs},
            'memory': result_memory, **traced,
            **({'windowsEnv': {**win_env_info, 'apiCalls': win_api_calls}} if win_env_info is not None else {}),
            **({'allowSmc': True} if allow_smc else {}),
            'fault': state['fault'], 'systemInstruction': state['system'], 'error': error, 'zeroFilledBytes': zero_filled,
            'protectionMode': 'smc-rwx-enabled' if allow_smc else ('engine-page-permissions-with-unknown-rwx' if image.unknown_permission_regions else 'engine-page-permissions'),
            'unknownPermissionRegions': image.unknown_permission_regions, 'unknownPermissionPages': image.unknown_permission_pages,
            'pagePermissionMerges': image.page_permission_merges, 'pageSize': PAGE_SIZE, 'limitations': limitations}
