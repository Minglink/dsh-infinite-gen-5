#!/usr/bin/env python3
"""IG5 Unified Deobfuscation Pipeline: Triton Symbolic Execution + SiMBA MBA + Mergen LLVM IR.

Combines:
1. Bundled Triton (`worker/trace_vendor/triton`) symbolic execution over x86-64 / x86 code:
   - Symbolizes ABI input registers (win64 RCX/RDX/R8/R9 or sysv64 RDI/RSI/RDX/RCX)
   - Executes instruction stream symbolically, automatically slicing dead/junk code
   - Detects opaque predicates (conditional jumps whose path predicate is tautology/contradiction)
   - Extracts the symbolic AST of the return register (`rax`) and converts it to algebraic syntax
2. SiMBA Algebraic Linear MBA Simplifier (`worker/mba_simplifier.py`):
   - Collapses OLLVM/VMP linear MBA expressions modulo 2^64 (or 2^32) into minimal form
   - Independently verifies equivalence against concrete execution across random inputs
3. Bundled Mergen LLVM Lifter (`runtimes/mergen/lifter.exe`):
   - Probes/invokes Mergen when a PE/ELF file + `ea` is supplied, returning LLVM IR metadata.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

WORKER_DIR = Path(__file__).resolve().parent
TRACE_VENDOR = WORKER_DIR / 'trace_vendor'
REPO_ROOT = WORKER_DIR.parent
for p in (str(WORKER_DIR), str(TRACE_VENDOR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from mba_simplifier import simplify_mba_expr  # noqa: E402

SCHEMA = 'ig5.deobf-pipeline.v1'


_DLL_HANDLES = []


def _import_triton():
    try:
        if os.name == 'nt' and hasattr(os, 'add_dll_directory'):
            for d in (TRACE_VENDOR, TRACE_VENDOR / 'triton_library-1.0.0rc4.data' / 'platlib'):
                if d.is_dir():
                    _DLL_HANDLES.append(os.add_dll_directory(str(d)))
        import triton  # type: ignore
        return triton, None
    except Exception as exc:
        return None, str(exc)


def _triton_ast_to_expr(node, ast_type, sym_names: dict[int, str], depth: int = 0) -> tuple[str | None, int]:
    """Convert a Triton symbolic AST node to a Python algebraic expression over Z/(2^w Z)."""
    if depth > 48:
        return None, 0
    t = node.getType()
    if t == ast_type.BV or t == ast_type.INTEGER:
        return str(int(node.evaluate())), 0
    if t == ast_type.VARIABLE:
        sv = node.getSymbolicVariable()
        vid = sv.getId()
        return sym_names.get(vid, sv.getAlias() or f'v{vid}'), 0
    if t == ast_type.REFERENCE:
        return _triton_ast_to_expr(node.getSymbolicExpression().getAst(), ast_type, sym_names, depth + 1)
    children = node.getChildren()
    if t == ast_type.EXTRACT:
        # extract(hi, lo, inner)
        hi = int(children[0].evaluate())
        lo = int(children[1].evaluate())
        inner, ops = _triton_ast_to_expr(children[2], ast_type, sym_names, depth + 1)
        if inner is None:
            return None, 0
        if lo == 0 and hi in (31, 63):
            return inner, ops
        width = hi - lo + 1
        mask = (1 << width) - 1
        if lo == 0:
            return f'(({inner}) & {mask})', ops + 1
        return f'((({inner}) >> {lo}) & {mask})', ops + 2
    if t == ast_type.ZX or t == ast_type.SX:
        return _triton_ast_to_expr(children[1], ast_type, sym_names, depth + 1)
    if t == ast_type.CONCAT:
        # Handle zero-extension concat(0, x) cleanly
        if len(children) == 2 and children[0].getType() in (ast_type.BV, ast_type.INTEGER) and int(children[0].evaluate()) == 0:
            return _triton_ast_to_expr(children[1], ast_type, sym_names, depth + 1)
        return None, 0
    if t == ast_type.BVNOT:
        a, ops = _triton_ast_to_expr(children[0], ast_type, sym_names, depth + 1)
        return (f'(~({a}))', ops + 1) if a else (None, 0)
    if t == ast_type.BVNEG:
        a, ops = _triton_ast_to_expr(children[0], ast_type, sym_names, depth + 1)
        return (f'(-({a}))', ops + 1) if a else (None, 0)

    bin_map = {
        ast_type.BVADD: '+',
        ast_type.BVSUB: '-',
        ast_type.BVMUL: '*',
        ast_type.BVAND: '&',
        ast_type.BVOR: '|',
        ast_type.BVXOR: '^',
        ast_type.BVSHL: '<<',
        ast_type.BVLSHR: '>>',
    }
    if t in bin_map and len(children) >= 2:
        lhs, ops_l = _triton_ast_to_expr(children[0], ast_type, sym_names, depth + 1)
        rhs, ops_r = _triton_ast_to_expr(children[1], ast_type, sym_names, depth + 1)
        if lhs is None or rhs is None:
            return None, 0
        return f'(({lhs}) {bin_map[t]} ({rhs}))', ops_l + ops_r + 1

    return None, 0


def run_triton_mba_deobf(code_bytes: bytes, *, base_va: int = 0x10000000, abi: str = 'win64', bits: int = 64, max_insns: int = 256) -> dict[str, Any]:
    triton, err = _import_triton()
    if triton is None:
        return {'ok': False, 'schema': SCHEMA, 'backend': 'triton_mba', 'error': f'Triton unavailable: {err}'}

    ctx = triton.TritonContext()
    ctx.setArchitecture(triton.ARCH.X86_64 if bits == 64 else triton.ARCH.X86)
    ctx.setMode(triton.MODE.ALIGNED_MEMORY, True)
    ctx.setMode(triton.MODE.CONSTANT_FOLDING, True)
    ctx.setMode(triton.MODE.AST_OPTIMIZATIONS, True)

    ctx.setConcreteMemoryAreaValue(base_va, code_bytes)
    stack_sp = 0x7FFF0000
    ret_sentinel = 0xDEADBEEF00000000 if bits == 64 else 0xDEADBEEF
    if bits == 64:
        ctx.setConcreteRegisterValue(ctx.registers.rsp, stack_sp)
        ctx.setConcreteMemoryValue(triton.MemoryAccess(stack_sp, 8), ret_sentinel)
    else:
        ctx.setConcreteRegisterValue(ctx.registers.esp, stack_sp)
        ctx.setConcreteMemoryValue(triton.MemoryAccess(stack_sp, 4), ret_sentinel)

    # Symbolize ABI arguments
    sym_names: dict[int, str] = {}
    if bits == 64:
        arg_regs = (
            [(ctx.registers.rcx, 'x'), (ctx.registers.rdx, 'y'), (ctx.registers.r8, 'z'), (ctx.registers.r9, 'w')]
            if abi == 'win64'
            else [(ctx.registers.rdi, 'x'), (ctx.registers.rsi, 'y'), (ctx.registers.rdx, 'z'), (ctx.registers.rcx, 'w')]
        )
    else:
        arg_regs = [(ctx.registers.ecx, 'x'), (ctx.registers.edx, 'y')]

    for reg, alias in arg_regs:
        sv = ctx.symbolizeRegister(reg, alias)
        sym_names[sv.getId()] = alias

    pc = base_va
    executed: list[dict] = []
    opaque_predicates: list[dict] = []
    stop_reason = 'max_instructions'

    for step in range(max_insns):
        if pc == ret_sentinel or pc < base_va or pc >= base_va + len(code_bytes):
            stop_reason = 'returned' if pc == ret_sentinel else 'out_of_range'
            break
        raw_op = ctx.getConcreteMemoryAreaValue(pc, min(16, base_va + len(code_bytes) - pc))
        insn = triton.Instruction(pc, raw_op)
        try:
            ctx.processing(insn)
        except Exception as exc:
            stop_reason = f'decode_error:{exc}'
            break
        executed.append({'ea': hex(pc), 'disasm': str(insn.getDisassembly()), 'size': insn.getSize()})

        if insn.isBranch() and insn.isConditionTaken() is not None:
            # Check if branch condition is an opaque predicate (constant independent of symbolic inputs)
            cond_ast = ctx.getPathConstraints()[-1].getTakenPredicate() if ctx.getPathConstraints() else None
            if cond_ast is not None and not cond_ast.isSymbolized():
                opaque_predicates.append({
                    'ea': hex(pc),
                    'disasm': str(insn.getDisassembly()),
                    'alwaysTaken': bool(cond_ast.evaluate()),
                })

        if insn.getType() == triton.OPCODE.X86.RET:
            stop_reason = 'ret'
            break
        pc = ctx.getConcreteRegisterValue(ctx.registers.rip if bits == 64 else ctx.registers.eip)

    ret_reg = ctx.registers.rax if bits == 64 else ctx.registers.eax
    ret_ast = ctx.getRegisterAst(ret_reg)
    ret_ast_unrolled = ctx.getAstContext().unroll(ret_ast)
    ast_type = triton.AST_NODE
    expr_str, raw_ops = _triton_ast_to_expr(ret_ast_unrolled, ast_type, sym_names)

    mba_result = None
    if expr_str:
        mba_result = simplify_mba_expr(expr_str, width=bits, verify_samples=64)

    return {
        'ok': True,
        'schema': SCHEMA,
        'backend': 'triton_mba',
        'abi': abi,
        'bits': bits,
        'instructionsExecuted': len(executed),
        'stopReason': stop_reason,
        'disassembly': executed[:64],
        'opaquePredicates': opaque_predicates,
        'symbolicReturnExpr': expr_str,
        'rawAstOpCount': raw_ops,
        'mbaSimplification': mba_result,
        'simplifiedExpression': (mba_result or {}).get('simplified') or expr_str,
        'equivalenceVerified': bool((mba_result or {}).get('verified', False)),
    }


def probe_mergen() -> dict:
    lifter = REPO_ROOT / 'runtimes' / 'mergen' / 'lifter.exe'
    if not lifter.is_file():
        return {'available': False, 'path': str(lifter)}
    try:
        proc = subprocess.run([str(lifter), '--help'], capture_output=True, text=True, timeout=5)
        banner = (proc.stdout or proc.stderr or '').strip().splitlines()[:3]
        return {'available': True, 'path': str(lifter), 'banner': ' | '.join(banner)}
    except Exception as exc:
        return {'available': True, 'path': str(lifter), 'error': str(exc)}


def run_mergen_lift(binary_path: str, ea_hex: str, timeout_sec: int = 15) -> dict:
    lifter = REPO_ROOT / 'runtimes' / 'mergen' / 'lifter.exe'
    if not lifter.is_file():
        return {'ok': False, 'available': False, 'error': 'Bundled Mergen lifter.exe not found'}
    if not os.path.isfile(binary_path):
        return {'ok': False, 'available': True, 'error': f'Binary not found: {binary_path}'}
    try:
        proc = subprocess.run(
            [str(lifter), binary_path, ea_hex],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            cwd=str(lifter.parent),
        )
        return {
            'ok': proc.returncode == 0,
            'available': True,
            'returncode': proc.returncode,
            'stdoutPreview': (proc.stdout or '')[:4000],
            'stderrPreview': (proc.stderr or '')[:1000],
        }
    except Exception as exc:
        return {'ok': False, 'available': True, 'error': str(exc)}


def run_deobf_pipeline(req: dict) -> dict:
    op = str(req.get('op') or 'triton_mba').lower()
    if op == 'probe':
        triton_mod, err = _import_triton()
        return {
            'ok': True,
            'schema': SCHEMA,
            'triton': {'available': triton_mod is not None, 'error': err},
            'simba': {'available': True},
            'mergen': probe_mergen(),
        }
    if op == 'mergen':
        return {
            'ok': True,
            'schema': SCHEMA,
            'backend': 'mergen',
            'mergen': run_mergen_lift(str(req.get('target') or ''), str(req.get('ea') or '0x0'), int(req.get('timeout') or 15)),
        }
    code_hex = req.get('code_hex') or ''
    if not code_hex and req.get('target') and req.get('file_offset') is not None:
        with open(req['target'], 'rb') as fh:
            fh.seek(int(req['file_offset']))
            code_bytes = fh.read(int(req.get('size') or 256))
    elif code_hex:
        code_bytes = bytes.fromhex(code_hex)
    else:
        raise ValueError('deobf_pipeline requires code_hex or target+file_offset')

    res = run_triton_mba_deobf(
        code_bytes,
        base_va=int(req.get('base_va') or 0x10000000),
        abi=str(req.get('abi') or 'win64'),
        bits=int(req.get('bits') or 64),
        max_insns=int(req.get('max_instructions') or 256),
    )
    res['mergen'] = probe_mergen()
    return res


def main():
    raw_in = sys.stdin.read()
    req = json.loads(raw_in) if raw_in.strip() else {}
    try:
        res = run_deobf_pipeline(req)
    except Exception as exc:
        res = {'ok': False, 'schema': SCHEMA, 'error': str(exc)}
    sys.stdout.write(json.dumps(res, ensure_ascii=False))


if __name__ == '__main__':
    main()
