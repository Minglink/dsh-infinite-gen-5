#!/usr/bin/env python3
"""IG5 Decompile-Compile-Verify Semantic Equivalence Engine (Unicorn-backed).

Executes the REAL machine-code function in bundled Unicorn 2.1.4 on edge cases +
random test vectors (or caller-supplied vectors), runs a candidate re-implementation
(algebraic expression or Python function) on the EXACT same inputs, and reports:
- `equivalenceVerified`: True iff all vectors match bit-for-bit modulo return width
- `vectorsTested`, `vectorsPassed`, `vectorsFailed`
- `counterexamples`: exact disagreeing `{args, binaryResult, candidateResult}` inputs.
"""
from __future__ import annotations

import ast
import json
import os
import random
import struct
import sys
import time
from pathlib import Path
from typing import Any

WORKER_DIR = Path(__file__).resolve().parent
VENDOR_DIR = WORKER_DIR / 'vendor'
for p in (str(WORKER_DIR), str(VENDOR_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import unicorn as uc  # noqa: E402
from unicorn import x86_const, arm64_const  # noqa: E402
from kernel_image import BinaryImage  # noqa: E402

SCHEMA = 'ig5.equiv-verify.v1'
PAGE_SIZE = 0x1000


def _align_up(v: int, a: int = PAGE_SIZE) -> int:
    return (v + a - 1) & ~(a - 1)


def _align_down(v: int, a: int = PAGE_SIZE) -> int:
    return v & ~(a - 1)


def _compile_candidate(candidate_src: str, arg_names: list[str], ret_bits: int):
    src = candidate_src.strip()
    mask = (1 << ret_bits) - 1
    safe_builtins = {
        'abs': abs, 'min': min, 'max': max, 'int': int, 'bool': bool, 'len': len, 'range': range, 'sum': sum,
    }
    if src.startswith('def '):
        tree = ast.parse(src, mode='exec')
        # Block imports and attribute access starting with __
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                raise ValueError('Imports are forbidden in equivalence verification candidates')
            if isinstance(node, ast.Attribute) and node.attr.startswith('__'):
                raise ValueError('Dunder attribute access is forbidden')
        ns: dict[str, Any] = {'__builtins__': safe_builtins}
        exec(compile(tree, '<candidate>', 'exec'), ns, ns)
        fn = next((v for k, v in ns.items() if callable(v) and not k.startswith('_')), None)
        if fn is None:
            raise ValueError('Candidate source defined no callable function')
        return lambda args: int(fn(*args)) & mask

    # Pure expression mode: e.g. "(x + y) ^ 0x55"
    tree = ast.parse(src, mode='eval')
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr.startswith('__'):
            raise ValueError('Dunder attribute access is forbidden')
    code = compile(tree, '<candidate-expr>', 'eval')

    def eval_expr(args: list[int]) -> int:
        env = {'__builtins__': safe_builtins}
        for i, name in enumerate(arg_names):
            env[name] = args[i] if i < len(args) else 0
        # Also bind a0, a1, ... and arg0, arg1, ...
        for i, val in enumerate(args):
            env[f'a{i}'] = val
            env[f'arg{i}'] = val
        return int(eval(code, env, env)) & mask

    return eval_expr


def _build_vectors(arg_count: int, arg_bits: int, random_count: int, custom_vectors: list[list[int]] | None) -> list[list[int]]:
    if custom_vectors:
        return [[int(x, 0) if isinstance(x, str) else int(x) for x in v] for v in custom_vectors[:128]]
    mask = (1 << arg_bits) - 1
    edge = [0, 1, 2, 7, 0x55, (1 << (arg_bits - 1)) - 1, 1 << (arg_bits - 1), mask - 1, mask]
    vecs: list[list[int]] = []
    if arg_count == 0:
        return [[]]
    if arg_count == 1:
        for e in edge:
            vecs.append([e])
    else:
        for e in edge[:6]:
            vecs.append([e] * arg_count)
        vecs.append([0, 1] + [0] * max(0, arg_count - 2))
        vecs.append([1, 0] + [0] * max(0, arg_count - 2))
        vecs.append([0x12345678 & mask, 0x87654321 & mask] + [3] * max(0, arg_count - 2))
    rng = random.Random(0x165_E01F)
    for _ in range(max(0, min(random_count, 96))):
        vecs.append([rng.getrandbits(arg_bits) for _ in range(arg_count)])
    return vecs[:128]


def _run_unicorn_vector(
    arch: str,
    bits: int,
    abi: str,
    regions: list[tuple[int, bytes, int]],
    entry_va: int,
    args: list[int],
    ret_bits: int,
    max_insns: int,
) -> tuple[bool, int | None, str]:
    if arch == 'arm64':
        mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
    else:
        mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64 if bits == 64 else uc.UC_MODE_32)

    mapped: list[tuple[int, int]] = []

    def map_safe(addr: int, size: int):
        s = _align_down(addr)
        e = _align_up(addr + max(size, 1))
        p = s
        while p < e:
            if not any(lo <= p < hi for lo, hi in mapped):
                mu.mem_map(p, PAGE_SIZE, uc.UC_PROT_ALL)
                mapped.append((p, p + PAGE_SIZE))
            p += PAGE_SIZE

    for base, data, vsize in regions:
        map_safe(base, max(len(data), vsize))
        if data:
            mu.mem_write(base, data)

    stack_base = 0x00000000_00F00000
    stack_size = 0x20000
    sentinel = 0x00000000_7FFFF000
    map_safe(stack_base, stack_size)
    map_safe(sentinel, PAGE_SIZE)
    sp = stack_base + stack_size - 0x1000

    if arch == 'arm64':
        mu.reg_write(arm64_const.UC_ARM64_REG_SP, sp)
        mu.reg_write(arm64_const.UC_ARM64_REG_LR, sentinel)
        arm_regs = [arm64_const.UC_ARM64_REG_X0, arm64_const.UC_ARM64_REG_X1, arm64_const.UC_ARM64_REG_X2, arm64_const.UC_ARM64_REG_X3]
        for i, val in enumerate(args[:4]):
            mu.reg_write(arm_regs[i], val & 0xFFFFFFFFFFFFFFFF)
    elif bits == 64:
        mu.mem_write(sp, struct.pack('<Q', sentinel))
        mu.reg_write(x86_const.UC_X86_REG_RSP, sp)
        mu.reg_write(x86_const.UC_X86_REG_RBP, sp + 0x100)
        regs = (
            [x86_const.UC_X86_REG_RCX, x86_const.UC_X86_REG_RDX, x86_const.UC_X86_REG_R8, x86_const.UC_X86_REG_R9]
            if abi == 'win64'
            else [x86_const.UC_X86_REG_RDI, x86_const.UC_X86_REG_RSI, x86_const.UC_X86_REG_RDX, x86_const.UC_X86_REG_RCX]
        )
        for i, val in enumerate(args[:4]):
            mu.reg_write(regs[i], val & 0xFFFFFFFFFFFFFFFF)
        for i, val in enumerate(args[4:]):
            mu.mem_write(sp + 0x28 + i * 8, struct.pack('<Q', val & 0xFFFFFFFFFFFFFFFF))
    else:
        mu.mem_write(sp, struct.pack('<I', sentinel))
        for i, val in enumerate(args):
            mu.mem_write(sp + 4 + i * 4, struct.pack('<I', val & 0xFFFFFFFF))
        mu.reg_write(x86_const.UC_X86_REG_ESP, sp)
        mu.reg_write(x86_const.UC_X86_REG_EBP, sp + 0x100)

    try:
        mu.emu_start(entry_va, sentinel, timeout=1_000_000, count=max_insns)
    except uc.UcError as err:
        return False, None, f'uc_error:{err}'

    mask = (1 << ret_bits) - 1
    if arch == 'arm64':
        res = mu.reg_read(arm64_const.UC_ARM64_REG_X0) & mask
    elif bits == 64:
        res = mu.reg_read(x86_const.UC_X86_REG_RAX) & mask
    else:
        res = mu.reg_read(x86_const.UC_X86_REG_EAX) & mask
    return True, res, 'ok'


def verify_equivalence(req: dict) -> dict:
    t0 = time.monotonic()
    target = req.get('target')
    code_hex = req.get('code_hex')
    candidate = req.get('candidate')
    if not candidate or not isinstance(candidate, str):
        raise ValueError('verify_equiv requires candidate (expression or Python def)')

    regions: list[tuple[int, bytes, int]] = []
    if code_hex:
        raw = bytes.fromhex(code_hex)
        arch = str(req.get('arch') or 'x86').lower()
        bits = int(req.get('bits') or 64)
        entry_va = int(req.get('ea') or '0x10000000', 0) if isinstance(req.get('ea'), str) else int(req.get('ea') or 0x10000000)
        regions.append((entry_va, raw, len(raw)))
    elif target and os.path.isfile(target):
        img = BinaryImage.from_file(target)
        arch_norm = str(img.architecture or '').lower()
        arch = 'arm64' if arch_norm in ('arm64', 'aarch64') else 'x86'
        bits = int(img.bits or 64)
        for r in img.regions:
            if r.size > 0:
                regions.append((r.start, bytes(r.data), r.size))
        ea_param = req.get('ea')
        if not ea_param:
            raise ValueError('verify_equiv on a binary file requires explicit function ea')
        entry_va = int(ea_param, 0) if isinstance(ea_param, str) else int(ea_param)
    else:
        raise ValueError('verify_equiv requires target binary path or code_hex')

    abi = str(req.get('abi') or ('aapcs64' if arch == 'arm64' else ('win64' if bits == 64 else 'cdecl'))).lower()
    arg_names = list(req.get('arg_names') or ['x', 'y', 'z', 'w'])
    arg_count = int(req.get('arg_count') if req.get('arg_count') is not None else 2)
    ret_bits = int(req.get('ret_bits') or bits)
    arg_bits = int(req.get('arg_bits') or ret_bits)
    max_insns = int(req.get('max_instructions') or 50000)
    random_count = int(req.get('random_count') if req.get('random_count') is not None else 24)
    custom_vectors = req.get('vectors')

    cand_fn = _compile_candidate(candidate, arg_names[:arg_count], ret_bits)
    vectors = _build_vectors(arg_count, arg_bits, random_count, custom_vectors)

    passed = 0
    failed = 0
    errors = 0
    counterexamples: list[dict] = []
    samples: list[dict] = []

    for vec in vectors:
        ok, bin_res, status = _run_unicorn_vector(arch, bits, abi, regions, entry_va, vec, ret_bits, max_insns)
        if not ok or bin_res is None:
            errors += 1
            if len(counterexamples) < 8:
                counterexamples.append({'args': [hex(v) for v in vec], 'error': status})
            continue
        try:
            cand_res = cand_fn(vec)
        except Exception as exc:
            errors += 1
            if len(counterexamples) < 8:
                counterexamples.append({'args': [hex(v) for v in vec], 'binaryResult': hex(bin_res), 'candidateError': str(exc)})
            continue
        if bin_res == cand_res:
            passed += 1
            if len(samples) < 6:
                samples.append({'args': [hex(v) for v in vec], 'result': hex(bin_res), 'match': True})
        else:
            failed += 1
            if len(counterexamples) < 8:
                counterexamples.append({
                    'args': [hex(v) for v in vec],
                    'binaryResult': hex(bin_res),
                    'candidateResult': hex(cand_res),
                })

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        'ok': True,
        'schema': SCHEMA,
        'entryEa': hex(entry_va),
        'arch': arch,
        'bits': bits,
        'abi': abi,
        'retBits': ret_bits,
        'candidate': candidate,
        'equivalenceVerified': (passed > 0 and failed == 0 and errors == 0),
        'vectorsTested': len(vectors),
        'vectorsPassed': passed,
        'vectorsFailed': failed,
        'executionErrors': errors,
        'counterexamples': counterexamples,
        'sampleMatches': samples,
        'elapsedMs': elapsed_ms,
    }


def main():
    raw_in = sys.stdin.read()
    req = json.loads(raw_in) if raw_in.strip() else {}
    try:
        res = verify_equivalence(req)
    except Exception as exc:
        res = {'ok': False, 'schema': SCHEMA, 'error': str(exc)}
    sys.stdout.write(json.dumps(res, ensure_ascii=False))


if __name__ == '__main__':
    main()
