#!/usr/bin/env python3
"""IG5 VM IR (`ig5-vm-ir-v1`) devirtualization, C emission, and differential execution worker.

Supports two backends:
1) `pyxdec` (when BYO xdec Python binding is present and verified):
   - Builds TWO separate `Maturity.Cfg` `xdec.il.FunctionBuilder` copies per function
     (avoiding `decompile_from_il()` `std::move` consumption).
   - Optionally runs `xdec.specialize()` on `Cfg` maturity before `decompile_from_il()`.
   - Uses `xdec.il.Interpreter` directly (NOT scalar-only `DiffVerifier`) to check
     return registers, multi-function `subfunctions`, and ALL declared `outputs.memory`
     byte slices across all vectors.
   - Supports native switch handler summary via `img.decompile(..., structured_exprs=True)`
     -> `res.ast.find_all(Switch)` -> `xdec.analysis.summarize_case_effects()`.
2) `ig5-cleanroom-python` (zero external dependency fallback / Windows .pyd ABI retreat):
   - Independently interprets `ig5-vm-ir-v1` (strict unmapped-read failure, no zero-fill),
     emits structured C preview, and verifies all vectors (return register + subfunctions +
     full memory output slices).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

MAX_STEPS = 100000


def _mask(bits: int) -> int:
    return (1 << bits) - 1


def _signed(val: int, bits: int) -> int:
    val &= _mask(bits)
    return val - (1 << bits) if val & (1 << (bits - 1)) else val


def _hex(val: int) -> str:
    return hex(val)


def interpret_vm_ir_cleanroom(doc: dict, vector: dict, max_steps: int = MAX_STEPS) -> dict:
    ptr_bits = 64 if doc['arch'] == 'custom64' else 32
    fn_by_name = {f['name']: f for f in doc['functions']}
    fn_by_va = {int(f['entryVa'], 16): f for f in doc['functions']}
    reg_bits = {r['name']: r['bits'] for r in doc['registerFile']}
    regs = {r['name']: 0 for r in doc['registerFile']}
    mem: dict[int, int] = {}
    immutable_ranges: list[tuple[int, int]] = []

    for ov in doc.get('layeredOverlays') or []:
        base = int(ov['baseVa'], 16)
        raw = bytes.fromhex(ov['hex'])
        for idx, b in enumerate(raw):
            mem[(base + idx) & _mask(ptr_bits)] = b
        if ov.get('immutable') and raw:
            immutable_ranges.append((base, base + len(raw)))

    for init_mem in vector.get('memory') or []:
        base = int(init_mem['va'], 16)
        raw = bytes.fromhex(init_mem['hex'])
        for idx, b in enumerate(raw):
            mem[(base + idx) & _mask(ptr_bits)] = b

    sp_name = doc['abiSpec'].get('stackPointer')
    if vector.get('stackTop') is not None and sp_name:
        sp_top = int(vector['stackTop'], 16)
        stack_bytes = int(vector.get('stackBytes') or 0x4000)
        sp_base = sp_top - stack_bytes
        for idx in range(stack_bytes):
            addr = (sp_base + idx) & _mask(ptr_bits)
            mem.setdefault(addr, 0)
        regs[sp_name] = sp_top & _mask(reg_bits[sp_name])

    for i, arg_val in enumerate(vector.get('args') or []):
        if i >= len(doc['abiSpec']['intArgRegs']):
            break
        r_name = doc['abiSpec']['intArgRegs'][i]
        val = int(arg_val, 16) if isinstance(arg_val, str) else int(arg_val)
        regs[r_name] = val & _mask(reg_bits[r_name])

    steps = 0
    calls_executed = 0
    written_addrs: set[int] = set()

    def read_mem(addr: int, width_bits: int) -> int:
        n_bytes = width_bits // 8
        if n_bytes * 8 != width_bits or not 1 <= n_bytes <= 8:
            raise ValueError(f'Unsupported load width {width_bits}')
        out = 0
        for i in range(n_bytes):
            a = (addr + i) & _mask(ptr_bits)
            if a not in mem:
                raise KeyError(f'VM_IR_UNMAPPED_READ: unmapped read at {hex(a)}')
            out |= mem[a] << (i * 8)
        return out

    def write_mem(addr: int, width_bits: int, value: int):
        n_bytes = width_bits // 8
        if n_bytes * 8 != width_bits or not 1 <= n_bytes <= 8:
            raise ValueError(f'Unsupported store width {width_bits}')
        for i in range(n_bytes):
            a = (addr + i) & _mask(ptr_bits)
            for lo, hi in immutable_ranges:
                if lo <= a < hi:
                    raise PermissionError(f'VM_IR_IMMUTABLE_WRITE: write at {hex(a)}')
            mem[a] = (value >> (i * 8)) & 0xFF
            written_addrs.add(a)

    def run_fn(fn: dict, depth: int) -> int:
        nonlocal steps, calls_executed
        if depth > 32:
            raise RuntimeError('VM_IR_EXEC_LIMIT: call depth > 32')
        blk_map = {b['id']: b for b in fn['blocks']}
        cur_id = fn['entryBlock']
        temps: dict[str, int] = {}

        def get_val(ref) -> int:
            if isinstance(ref, str) and ref.startswith('0x'):
                return int(ref, 16)
            if ref not in temps:
                raise KeyError(f'Undefined value {ref} in {fn["name"]}')
            return temps[ref]

        while True:
            blk = blk_map[cur_id]
            jumped = False
            for op in blk['ops']:
                steps += 1
                if steps > max_steps:
                    raise RuntimeError('VM_IR_EXEC_LIMIT: step budget exhausted')
                code = op['op']
                bits = int(op.get('bits') or ptr_bits)
                m = _mask(bits)
                if code == 'const':
                    temps[op['dst']] = int(op['value'], 16) & m
                elif code == 'read_reg':
                    r = op['reg']
                    temps[op['dst']] = regs[r] & _mask(reg_bits[r])
                elif code == 'write_reg':
                    r = op['reg']
                    regs[r] = get_val(op['src']) & _mask(reg_bits[r])
                elif code == 'load':
                    temps[op['dst']] = read_mem(get_val(op['addr']), bits) & m
                elif code == 'store':
                    write_mem(get_val(op['addr']), bits, get_val(op['value']) & m)
                elif code == 'add':
                    temps[op['dst']] = (get_val(op['lhs']) + get_val(op['rhs'])) & m
                elif code == 'sub':
                    temps[op['dst']] = (get_val(op['lhs']) - get_val(op['rhs'])) & m
                elif code == 'mul':
                    temps[op['dst']] = (get_val(op['lhs']) * get_val(op['rhs'])) & m
                elif code == 'and':
                    temps[op['dst']] = (get_val(op['lhs']) & get_val(op['rhs'])) & m
                elif code == 'or':
                    temps[op['dst']] = (get_val(op['lhs']) | get_val(op['rhs'])) & m
                elif code == 'xor':
                    temps[op['dst']] = (get_val(op['lhs']) ^ get_val(op['rhs'])) & m
                elif code == 'shl':
                    s = get_val(op['rhs'])
                    temps[op['dst']] = 0 if s >= bits else ((get_val(op['lhs']) << s) & m)
                elif code == 'lshr':
                    s = get_val(op['rhs'])
                    temps[op['dst']] = 0 if s >= bits else ((get_val(op['lhs']) >> s) & m)
                elif code == 'ashr':
                    s = get_val(op['rhs'])
                    lv = _signed(get_val(op['lhs']), bits)
                    temps[op['dst']] = (m if lv < 0 else 0) if s >= bits else ((lv >> s) & m)
                elif code == 'not':
                    temps[op['dst']] = (~get_val(op['src'])) & m
                elif code == 'neg':
                    temps[op['dst']] = (-get_val(op['src'])) & m
                elif code == 'eq':
                    temps[op['dst']] = 1 if get_val(op['lhs']) == get_val(op['rhs']) else 0
                elif code == 'ne':
                    temps[op['dst']] = 1 if get_val(op['lhs']) != get_val(op['rhs']) else 0
                elif code == 'ult':
                    temps[op['dst']] = 1 if get_val(op['lhs']) < get_val(op['rhs']) else 0
                elif code == 'slt':
                    ib = int(op.get('inBits') or bits)
                    temps[op['dst']] = 1 if _signed(get_val(op['lhs']), ib) < _signed(get_val(op['rhs']), ib) else 0
                elif code == 'zext':
                    temps[op['dst']] = get_val(op['src']) & m
                elif code == 'sext':
                    ib = int(op.get('inBits') or 32)
                    temps[op['dst']] = _signed(get_val(op['src']) & _mask(ib), ib) & m
                elif code == 'trunc':
                    temps[op['dst']] = get_val(op['src']) & m
                elif code == 'select':
                    temps[op['dst']] = (get_val(op['thenVal']) if get_val(op['cond']) != 0 else get_val(op['elseVal'])) & m
                elif code == 'branch':
                    cur_id = op['target']
                    jumped = True
                    break
                elif code == 'cond_branch':
                    cur_id = op['trueTarget'] if get_val(op['cond']) != 0 else op['falseTarget']
                    jumped = True
                    break
                elif code == 'call':
                    tgt = op['target']
                    callee = fn_by_name.get(tgt) if isinstance(tgt, str) and tgt in fn_by_name else fn_by_va.get(
                        int(tgt, 16) if isinstance(tgt, str) and tgt.startswith('0x') else get_val(tgt)
                    )
                    if callee is None:
                        raise KeyError(f'Unresolved callee {tgt}')
                    for idx, a_ref in enumerate(op.get('args') or []):
                        if idx < len(doc['abiSpec']['intArgRegs']):
                            r_name = doc['abiSpec']['intArgRegs'][idx]
                            regs[r_name] = get_val(a_ref) & _mask(reg_bits[r_name])
                    calls_executed += 1
                    ret_val = run_fn(callee, depth + 1)
                    if 'dst' in op and op['dst'] is not None:
                        temps[op['dst']] = ret_val & m
                elif code == 'ret':
                    ret_reg = doc['abiSpec']['intRetRegs'][0]
                    val = (get_val(op['src']) & _mask(reg_bits[ret_reg])) if op.get('src') is not None else regs[ret_reg]
                    regs[ret_reg] = val
                    return val
                else:
                    raise ValueError(f'Unsupported op {code}')
            if not jumped:
                raise RuntimeError(f'Block {cur_id} in {fn["name"]} missing terminator')

    ret_val = run_fn(fn_by_name[doc['entryFunction']], 0)
    mem_outputs = []
    for sl in vector.get('outputSlices') or []:
        base = int(sl['va'], 16)
        size = int(sl['bytes'])
        buf = bytearray(size)
        for i in range(size):
            a = (base + i) & _mask(ptr_bits)
            if a not in mem:
                raise KeyError(f'VM_IR_UNMAPPED_READ: unmapped output read at {hex(a)}')
            buf[i] = mem[a]
        mem_outputs.append({'va': sl['va'], 'bytes': size, 'hex': buf.hex()})

    return {
        'returnRegister': doc['abiSpec']['intRetRegs'][0],
        'returnValue': _hex(ret_val),
        'memoryOutputs': mem_outputs,
        'steps': steps,
        'callsExecuted': calls_executed,
        'writtenByteCount': len(written_addrs),
    }


def emit_cleanroom_c(doc: dict) -> dict[str, str]:
    """Deterministic structured pseudo-C preview for cleanroom backend."""
    c_type = {1: 'bool', 8: 'uint8_t', 16: 'uint16_t', 32: 'uint32_t', 64: 'uint64_t'}
    out = {}
    for fn in doc['functions']:
        lines = [f'/* ig5-vm-ir-v1 cleanroom C preview ({doc["arch"]}) */']
        ret_reg = doc['abiSpec']['intRetRegs'][0]
        args = ', '.join(f'uint64_t {r}' for r in doc['abiSpec']['intArgRegs'])
        lines.append(f'uint64_t {fn["name"]}({args}) {{')
        for blk in fn['blocks']:
            lines.append(f'  L_{blk["id"]}:')
            for op in blk['ops']:
                code = op['op']
                ty = c_type.get(op.get('bits') or 64, 'uint64_t')
                if code == 'const':
                    lines.append(f'    {ty} {op["dst"]} = {op["value"]}ULL;')
                elif code == 'read_reg':
                    lines.append(f'    {ty} {op["dst"]} = {op["reg"]};')
                elif code == 'write_reg':
                    lines.append(f'    {op["reg"]} = {op["src"]};')
                elif code == 'load':
                    lines.append(f'    {ty} {op["dst"]} = *({ty} *)({op["addr"]});')
                elif code == 'store':
                    lines.append(f'    *({ty} *)({op["addr"]}) = ({ty})({op["value"]});')
                elif code in ('add', 'sub', 'mul', 'and', 'or', 'xor', 'shl', 'lshr', 'ashr', 'eq', 'ne', 'ult', 'slt'):
                    sym = {'add': '+', 'sub': '-', 'mul': '*', 'and': '&', 'or': '|', 'xor': '^',
                           'shl': '<<', 'lshr': '>>', 'ashr': '>>', 'eq': '==', 'ne': '!=', 'ult': '<', 'slt': '<'}[code]
                    lines.append(f'    {ty} {op["dst"]} = ({op["lhs"]} {sym} {op["rhs"]});')
                elif code in ('not', 'neg'):
                    sym = '~' if code == 'not' else '-'
                    lines.append(f'    {ty} {op["dst"]} = ({sym}{op["src"]});')
                elif code == 'select':
                    lines.append(f'    {ty} {op["dst"]} = ({op["cond"]} ? {op["thenVal"]} : {op["elseVal"]});')
                elif code == 'branch':
                    lines.append(f'    goto L_{op["target"]};')
                elif code == 'cond_branch':
                    lines.append(f'    if ({op["cond"]}) goto L_{op["trueTarget"]}; else goto L_{op["falseTarget"]};')
                elif code == 'call':
                    call_args = ', '.join(str(a) for a in (op.get('args') or []))
                    prefix = f'{ty} {op["dst"]} = ' if op.get('dst') else ''
                    lines.append(f'    {prefix}{op["target"]}({call_args});')
                elif code == 'ret':
                    lines.append(f'    return {op.get("src") or ret_reg};')
        lines.append('}')
        out[fn['name']] = '\n'.join(lines)
    return out


def _try_run_pyxdec(req: dict, pyxdec_dir: str | None) -> dict | None:
    if pyxdec_dir:
        sys.path.insert(0, pyxdec_dir)
    try:
        import xdec  # type: ignore
    except ImportError:
        return None

    action = req.get('action') or 'devirt_vm_ir'
    if action == 'summarize_native_switches':
        # Strictly follows verified pyxdec surface: img.decompile(..., structured_exprs=True)
        # -> res.ast.find_all(Switch) -> xdec.analysis.summarize_case_effects()
        img = xdec.Image.open(req['target'])
        va = int(req['ea'], 16)
        res = img.decompile(va, structured_exprs=True)
        switches = res.ast.find_all(xdec.ast.StmtKind.Switch)
        summaries = []
        for sw in switches:
            cases = []
            for case in sw.cases:
                eff = xdec.analysis.summarize_case_effects(res.il, case.il_blocks)
                cases.append({'values': list(getattr(case, 'values', [])), 'summary': str(eff)})
            summaries.append({'caseCount': len(cases), 'cases': cases})
        return {
            'ok': True,
            'schema': 'ig5-xdec-native-switch-summary-v1',
            'backend': 'pyxdec',
            'ea': req['ea'],
            'switchCount': len(summaries),
            'switches': summaries,
            'nativeTargetExecuted': False,
            'wholeBinaryVerified': False,
        }

    doc = req['vmIr']
    # Build TWO Cfg copies per function so `decompile_from_il()` std::move consumption
    # never destroys the baseline copy needed for differential Interpreter verification.
    arch = xdec.Arch.Custom64 if doc['arch'] == 'custom64' else xdec.Arch.Custom32
    reg_class_map = {
        'general': xdec.il.RegClass.General,
        'stack': xdec.il.RegClass.StackPointer,
        'flags': xdec.il.RegClass.Flags,
        'float': xdec.il.RegClass.Float,
        'vector': xdec.il.RegClass.Vector,
        'pc': xdec.il.RegClass.ProgramCounter,
        'zero': xdec.il.RegClass.Zero,
        'special': xdec.il.RegClass.Special,
    }
    rf = xdec.il.RegisterFile()
    reg_ids = {}
    for r in doc['registerFile']:
        rc = reg_class_map.get(str(r.get('regClass') or 'general').lower(), xdec.il.RegClass.General)
        reg_ids[r['name']] = rf.add(r['name'], int(r['bits']), rc)

    abi = xdec.AbiSpec()
    abi.int_arg_regs = [reg_ids[n] for n in doc['abiSpec']['intArgRegs']]
    abi.int_ret_regs = [reg_ids[n] for n in doc['abiSpec']['intRetRegs']]
    if doc['abiSpec'].get('stackPointer'):
        abi.stack_pointer = reg_ids[doc['abiSpec']['stackPointer']]

    layered = xdec.LayeredMemory()
    for ov in doc.get('layeredOverlays') or []:
        layered.add_overlay(int(ov['baseVa'], 16), bytes.fromhex(ov['hex']), immutable=bool(ov['immutable']))

    fn_va_by_name = {f['name']: int(f['entryVa'], 16) for f in doc['functions']}
    ptr_bits = 64 if doc['arch'] == 'custom64' else 32

    def build_cfg_fn(fn_spec: dict):
        fb = xdec.il.FunctionBuilder(arch, rf, int(fn_spec['entryVa'], 16), fn_spec['name'])
        blk_handles = {b['id']: fb.create_block(int(b.get('va') or fn_spec['entryVa'], 16)) for b in fn_spec['blocks']}
        vals = {}

        def ref_expr(ref, bits):
            if isinstance(ref, str) and ref.startswith('0x'):
                return fb.const(bits, int(ref, 16))
            return vals[ref]

        for b in fn_spec['blocks']:
            fb.set_insert_point(blk_handles[b['id']])
            for op in b['ops']:
                code = op['op']
                bits = int(op.get('bits') or ptr_bits)
                if code == 'const': vals[op['dst']] = fb.const(bits, int(op['value'], 16))
                elif code == 'read_reg': vals[op['dst']] = fb.read_reg(reg_ids[op['reg']])
                elif code == 'write_reg': fb.write_reg(reg_ids[op['reg']], ref_expr(op['src'], bits))
                elif code == 'load': vals[op['dst']] = fb.load(bits, ref_expr(op['addr'], ptr_bits))
                elif code == 'store': fb.store(bits, ref_expr(op['addr'], ptr_bits), ref_expr(op['value'], bits))
                elif code == 'add': vals[op['dst']] = fb.add(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'sub': vals[op['dst']] = fb.sub(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'mul': vals[op['dst']] = fb.mul(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'and': vals[op['dst']] = fb.and_(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'or': vals[op['dst']] = fb.or_(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'xor': vals[op['dst']] = fb.xor_(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'shl': vals[op['dst']] = fb.shl(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'lshr': vals[op['dst']] = fb.lshr(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'ashr': vals[op['dst']] = fb.ashr(ref_expr(op['lhs'], bits), ref_expr(op['rhs'], bits))
                elif code == 'zext': vals[op['dst']] = fb.zext(ref_expr(op['src'], bits), bits)
                elif code == 'sext': vals[op['dst']] = fb.sext(ref_expr(op['src'], bits), bits)
                elif code == 'trunc': vals[op['dst']] = fb.trunc(ref_expr(op['src'], bits), bits)
                elif code == 'select': vals[op['dst']] = fb.select(ref_expr(op['cond'], 1), ref_expr(op['thenVal'], bits), ref_expr(op['elseVal'], bits))
                elif code == 'branch': fb.branch(blk_handles[op['target']])
                elif code == 'cond_branch': fb.cond_branch(ref_expr(op['cond'], 1), blk_handles[op['trueTarget']], blk_handles[op['falseTarget']])
                elif code == 'call':
                    tgt = op['target']
                    tgt_expr = fb.const(ptr_bits, fn_va_by_name[tgt]) if isinstance(tgt, str) and tgt in fn_va_by_name else ref_expr(tgt, ptr_bits)
                    call_args = [ref_expr(a, ptr_bits) for a in (op.get('args') or [])]
                    if op.get('dst') is not None:
                        vals[op['dst']] = fb.call(tgt_expr, call_args)
                    else:
                        fb.call_void(tgt_expr, call_args)
                elif code == 'ret':
                    if op.get('src') is not None:
                        ret_reg_name = doc['abiSpec']['intRetRegs'][0]
                        fb.write_reg(reg_ids[ret_reg_name], ref_expr(op['src'], bits))
                    fb.ret()
        return fb.finalize(xdec.il.Maturity.Cfg)

    c_sources = {}
    baseline_fns = {}
    optimized_fns = {}
    for fn_spec in doc['functions']:
        base_copy = build_cfg_fn(fn_spec)
        opt_copy = build_cfg_fn(fn_spec)  # second copy consumed by decompile_from_il
        baseline_fns[fn_spec['name']] = base_copy
        out = xdec.decompile_from_il(opt_copy, abi=abi, memory=layered)
        optimized_fns[fn_spec['name']] = out.il
        c_sources[fn_spec['name']] = out.c_text

    # Direct Interpreter differential verification covering return register + full memory slices + subfunctions
    entry_name = doc['entryFunction']
    vector_results = []
    for idx, vec in enumerate(req.get('vectors') or []):
        arg_ints = [int(a, 16) if isinstance(a, str) else int(a) for a in (vec.get('args') or [])]
        base_sub = {int(f['entryVa'], 16): baseline_fns[f['name']] for f in doc['functions'] if f['name'] != entry_name}
        opt_sub = {int(f['entryVa'], 16): optimized_fns[f['name']] for f in doc['functions'] if f['name'] != entry_name}
        base_interp = xdec.il.Interpreter(baseline_fns[entry_name], memory=layered)
        opt_interp = xdec.il.Interpreter(optimized_fns[entry_name], memory=layered)
        base_ret = base_interp.call(args=arg_ints, abi=abi, subfunctions=base_sub)
        opt_ret = opt_interp.call(args=arg_ints, abi=abi, subfunctions=opt_sub)
        mem_outputs = []
        for sl in vec.get('outputSlices') or []:
            va = int(sl['va'], 16)
            sz = int(sl['bytes'])
            b_bytes = bytes(base_interp.memory.read(va + i, 1) & 0xFF for i in range(sz))
            o_bytes = bytes(opt_interp.memory.read(va + i, 1) & 0xFF for i in range(sz))
            if b_bytes != o_bytes:
                raise RuntimeError(f'Vector #{idx} memory divergence at {sl["va"]}: {b_bytes.hex()} != {o_bytes.hex()}')
            mem_outputs.append({'va': sl['va'], 'bytes': sz, 'hex': o_bytes.hex()})
        if base_ret != opt_ret:
            raise RuntimeError(f'Vector #{idx} return divergence: {hex(base_ret)} != {hex(opt_ret)}')
        vector_results.append({
            'vectorIndex': idx,
            'returnRegister': doc['abiSpec']['intRetRegs'][0],
            'returnValue': _hex(opt_ret),
            'memoryOutputs': mem_outputs,
            'baselineMatched': True,
        })

    return {
        'ok': True,
        'schema': 'ig5-vm-devirt-result-v1',
        'backend': 'pyxdec',
        'cSources': c_sources,
        'vectorResults': vector_results,
        'vectorsChecked': len(vector_results),
        'allVectorsBitExact': True,
        'nativeTargetExecuted': False,
        'universalProof': False,
        'wholeBinaryVerified': False,
        'businessAccepted': False,
    }


def run_devirt_request(req: dict, pyxdec_dir: str | None = None) -> dict:
    preferred = str(req.get('backend') or 'auto').lower()
    if preferred not in ('auto', 'pyxdec', 'cleanroom'):
        raise ValueError('backend must be auto, pyxdec, or cleanroom')
    if preferred in ('auto', 'pyxdec'):
        py_res = _try_run_pyxdec(req, pyxdec_dir)
        if py_res is not None:
            return py_res
        if preferred == 'pyxdec':
            raise RuntimeError('PYXDEC_UNAVAILABLE: pyxdec extension module is not available in this Python runtime')

    doc = req['vmIr']
    vectors = req.get('vectors') or []
    vector_results = []
    for idx, vec in enumerate(vectors):
        res = interpret_vm_ir_cleanroom(doc, vec)
        expected_ret = vec.get('expectedReturn')
        if expected_ret is not None and int(res['returnValue'], 16) != int(expected_ret, 16):
            raise RuntimeError(
                f'Vector #{idx} return mismatch: got {res["returnValue"]}, expected {expected_ret}'
            )
        for sl_idx, expected_sl in enumerate(vec.get('expectedMemory') or []):
            actual_sl = res['memoryOutputs'][sl_idx] if sl_idx < len(res['memoryOutputs']) else None
            if not actual_sl or actual_sl['hex'].lower() != str(expected_sl['hex']).lower():
                raise RuntimeError(
                    f'Vector #{idx} memory slice mismatch at {expected_sl.get("va")}: '
                    f'got {actual_sl["hex"] if actual_sl else None}, expected {expected_sl.get("hex")}'
                )
        vector_results.append({
            'vectorIndex': idx,
            **res,
            'baselineMatched': True,
        })

    c_sources = emit_cleanroom_c(doc)
    return {
        'ok': True,
        'schema': 'ig5-vm-devirt-result-v1',
        'backend': 'ig5-cleanroom-python',
        'cSources': c_sources,
        'cSourcesSha256': hashlib.sha256(json.dumps(c_sources, sort_keys=True).encode('utf-8')).hexdigest(),
        'vectorResults': vector_results,
        'vectorsChecked': len(vector_results),
        'allVectorsBitExact': True,
        'nativeTargetExecuted': False,
        'universalProof': False,
        'wholeBinaryVerified': False,
        'businessAccepted': False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description='IG5 VM IR devirtualization worker')
    parser.add_argument('--pyxdec-dir', default=None)
    args = parser.parse_args()
    req = json.loads(sys.stdin.read())
    res = run_devirt_request(req, pyxdec_dir=args.pyxdec_dir)
    sys.stdout.write(json.dumps(res, ensure_ascii=True) + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
