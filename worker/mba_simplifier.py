#!/usr/bin/env python3
"""IG5 SiMBA / MSiMBA Algebraic Linear MBA Simplifier over Z/(2^w Z).

Implements Reichenwallner & Meerwald-Stadler's SiMBA truth-table Möbius inversion
for 1..4-variable linear Mixed Boolean-Arithmetic (MBA) expressions modulo 2^w,
paired with independent multi-point random w-bit concrete equivalence verification
so non-linear / invalid simplifications are never silently accepted.

Used both:
1. Standalone & inside `worker/deobf_pipeline.py` (Triton AST -> SiMBA reduction)
2. Inside `adapters/ghidra/deobfuscation_symbolic.py` (`ig5_microcode action=deobfuscate`)
"""
from __future__ import annotations

import ast
import json
import random
import sys
from typing import Any

SCHEMA = 'ig5.mba-simba.v1'


def _mask(width: int) -> int:
    return (1 << width) - 1


def _to_signed(val: int, width: int) -> int:
    m = _mask(width)
    v = val & m
    half = 1 << (width - 1)
    return v - (1 << width) if v >= half else v


def _safe_eval_ast(node: ast.AST, env: dict[str, int], width: int) -> int:
    m = _mask(width)
    if isinstance(node, ast.Expression):
        return _safe_eval_ast(node.body, env, width)
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return int(node.value) & m
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise ValueError(f'Unknown variable: {node.id}')
        return env[node.id] & m
    if isinstance(node, ast.UnaryOp):
        v = _safe_eval_ast(node.operand, env, width)
        if isinstance(node.op, ast.Invert):
            return (~v) & m
        if isinstance(node.op, ast.USub):
            return (-v) & m
        if isinstance(node.op, ast.UAdd):
            return v & m
        raise ValueError(f'Unsupported unary op: {type(node.op).__name__}')
    if isinstance(node, ast.BinOp):
        l = _safe_eval_ast(node.left, env, width)
        r = _safe_eval_ast(node.right, env, width)
        if isinstance(node.op, ast.Add):
            return (l + r) & m
        if isinstance(node.op, ast.Sub):
            return (l - r) & m
        if isinstance(node.op, ast.Mult):
            return (l * r) & m
        if isinstance(node.op, ast.BitAnd):
            return (l & r) & m
        if isinstance(node.op, ast.BitOr):
            return (l | r) & m
        if isinstance(node.op, ast.BitXor):
            return (l ^ r) & m
        if isinstance(node.op, ast.LShift):
            if r >= width:
                return 0
            return (l << r) & m
        if isinstance(node.op, ast.RShift):
            if r >= width:
                return 0
            return (l >> r) & m
        raise ValueError(f'Unsupported binary op: {type(node.op).__name__}')
    raise ValueError(f'Unsupported AST node: {type(node).__name__}')


def _collect_vars_and_ops(node: ast.AST) -> tuple[list[str], int]:
    names: list[str] = []
    seen: set[str] = set()
    ops = 0

    def walk(n: ast.AST):
        nonlocal ops
        if isinstance(n, ast.Expression):
            walk(n.body)
        elif isinstance(n, ast.Name):
            if n.id not in seen:
                seen.add(n.id)
                names.append(n.id)
        elif isinstance(n, ast.UnaryOp):
            ops += 1
            walk(n.operand)
        elif isinstance(n, ast.BinOp):
            ops += 1
            walk(n.left)
            walk(n.right)
        elif isinstance(n, ast.Constant):
            pass
        else:
            raise ValueError(f'Unsupported AST node: {type(n).__name__}')

    walk(node)
    return names, ops


def _mobius_basis(sig: list[int], nvars: int, width: int) -> list[int]:
    """Compute conjunction-basis coefficients a_S (mod 2^w) from boolean truth vector sig[0..2^n-1].

    For every S in 0..(2^n - 1):
      sig[v] = sum_{S subseteq v} a_S  (mod 2^w)
    Inverse (Möbius transform on subset lattice):
      a_S = sum_{T subseteq S} (-1)^(|S| - |T|) * sig[T]  (mod 2^w)
    """
    m = _mask(width)
    a = [v & m for v in sig]
    size = 1 << nvars
    for bit in range(nvars):
        step = 1 << bit
        for mask in range(size):
            if mask & step:
                a[mask] = (a[mask] - a[mask ^ step]) & m
    return a


def _format_coeff_term(coeff: int, term: str, width: int, is_first: bool) -> str:
    s = _to_signed(coeff, width)
    if s == 0:
        return ''
    if is_first:
        if s == 1:
            return term
        if s == -1:
            return f'-{term}'
        return f'{s}*{term}'
    if s == 1:
        return f' + {term}'
    if s == -1:
        return f' - {term}'
    if s > 0:
        return f' + {s}*{term}'
    return f' - {-s}*{term}'


def _reconstruct_minimal_expr(vars_list: list[str], sig: list[int], width: int) -> tuple[str, int, dict | None]:
    """Given truth-table signature sig[0..2^n-1] (mod 2^w), find minimal algebraic form.

    Returns (expr_str, op_count, canonical_op_dict_or_None).
    """
    n = len(vars_list)
    m = _mask(width)
    a = _mobius_basis(sig, n, width)
    c0 = a[0]
    s0 = _to_signed(c0, width)

    # Check 0-op constant
    if all(a[i] == 0 for i in range(1, len(a))):
        if s0 == 0:
            return '0', 0, {'opcode': 'COPY', 'constant': 0}
        if c0 == m:
            return '-1', 0, {'opcode': 'COPY', 'constant': m}
        return (str(s0) if -1024 <= s0 <= 1024 else hex(c0)), 0, {'opcode': 'COPY', 'constant': c0}

    # Check exact single-operation canonical forms over 1 or 2 variables first!
    # 1-var forms: x, -x, ~x
    if n >= 1:
        for i, v in enumerate(vars_list):
            v_sig = [((row >> i) & 1) for row in range(1 << n)]
            if sig == v_sig:
                return v, 0, {'opcode': 'COPY', 'vars': [v]}
            if sig == [(-val) & m for val in v_sig]:
                return f'-{v}', 1, {'opcode': 'INT_2COMP', 'vars': [v]}
            # ~x = -1 - x (so 0 -> -1, 1 -> -2 in two's complement; wait: on 1-bit corners ~0 = -1 (all 1s = m), ~1 = -2 (m-1))
            if sig == [(~val) & m for val in v_sig]:
                return f'~{v}', 1, {'opcode': 'INT_NEGATE', 'vars': [v]}

    # 2-var exact single-op templates (x+y, x-y, y-x, x^y, x&y, x|y, ~(x&y), ~(x|y), ~(x^y), x&~y, ~x&y)
    if n >= 2:
        for i in range(n):
            for j in range(i + 1, n):
                vx, vy = vars_list[i], vars_list[j]
                xs = [(row >> i) & 1 for row in range(1 << n)]
                ys = [(row >> j) & 1 for row in range(1 << n)]
                templates = [
                    (f'{vx} + {vy}', 1, 'INT_ADD', [vx, vy], [(x + y) & m for x, y in zip(xs, ys)]),
                    (f'{vx} - {vy}', 1, 'INT_SUB', [vx, vy], [(x - y) & m for x, y in zip(xs, ys)]),
                    (f'{vy} - {vx}', 1, 'INT_SUB', [vy, vx], [(y - x) & m for x, y in zip(xs, ys)]),
                    (f'{vx} ^ {vy}', 1, 'INT_XOR', [vx, vy], [(x ^ y) & m for x, y in zip(xs, ys)]),
                    (f'{vx} & {vy}', 1, 'INT_AND', [vx, vy], [(x & y) & m for x, y in zip(xs, ys)]),
                    (f'{vx} | {vy}', 1, 'INT_OR', [vx, vy], [(x | y) & m for x, y in zip(xs, ys)]),
                    (f'~({vx} & {vy})', 2, 'INT_NAND', [vx, vy], [(~(x & y)) & m for x, y in zip(xs, ys)]),
                    (f'~({vx} | {vy})', 2, 'INT_NOR', [vx, vy], [(~(x | y)) & m for x, y in zip(xs, ys)]),
                    (f'~({vx} ^ {vy})', 2, 'INT_XNOR', [vx, vy], [(~(x ^ y)) & m for x, y in zip(xs, ys)]),
                    (f'{vx} & ~{vy}', 2, 'INT_AND_NOT', [vx, vy], [(x & (~y)) & m for x, y in zip(xs, ys)]),
                    (f'~{vx} & {vy}', 2, 'INT_AND_NOT', [vy, vx], [((~x) & y) & m for x, y in zip(xs, ys)]),
                ]
                for expr_str, op_cnt, opcode, vnames, t_sig in templates:
                    if sig == t_sig:
                        return expr_str, op_cnt, {'opcode': opcode, 'vars': vnames}

    # Pure affine form: c0 + sum(c_i * x_i) when all higher conjunction coefficients (popcount >= 2) are 0!
    higher_nonzero = [idx for idx in range(1, len(a)) if bin(idx).count('1') >= 2 and a[idx] != 0]
    if not higher_nonzero:
        parts = []
        op_count = 0
        for i, v in enumerate(vars_list):
            coeff = a[1 << i]
            if coeff == 0:
                continue
            s = _to_signed(coeff, width)
            parts.append(_format_coeff_term(coeff, v, width, not parts))
            if abs(s) != 1:
                op_count += 1
            if len(parts) > 1 or s == -1:
                op_count += 1
        if s0 != 0:
            if not parts:
                parts.append(str(s0))
            elif s0 > 0:
                parts.append(f' + {s0}')
                op_count += 1
            else:
                parts.append(f' - {-s0}')
                op_count += 1
        expr = ''.join(parts) or '0'
        return expr, max(op_count, 1 if len(parts) > 1 else 0), {'opcode': 'AFFINE', 'vars': vars_list}

    # Check single-bitwise-expr + constant (e.g. (x ^ y) + c0, (x | y) + c0, (x & y) + c0)
    if n == 2 and s0 != 0:
        vx, vy = vars_list[0], vars_list[1]
        xs = [row & 1 for row in range(4)]
        ys = [(row >> 1) & 1 for row in range(4)]
        for sym, vals in (('^', [x ^ y for x, y in zip(xs, ys)]), ('|', [x | y for x, y in zip(xs, ys)]), ('&', [x & y for x, y in zip(xs, ys)])):
            shifted = [(v + c0) & m for v in vals]
            if sig == shifted:
                tail = f' + {s0}' if s0 > 0 else f' - {-s0}'
                return f'({vx} {sym} {vy}){tail}', 2, {'opcode': 'BITWISE_PLUS_CONST', 'vars': [vx, vy]}

    # General conjunction-basis reconstruction: c0 + sum_{S != 0} a_S * (&_{k in S} x_k)
    parts = []
    op_count = 0
    for mask_idx in range(1, len(a)):
        coeff = a[mask_idx]
        if coeff == 0:
            continue
        members = [vars_list[bit] for bit in range(n) if mask_idx & (1 << bit)]
        term = members[0] if len(members) == 1 else '(' + ' & '.join(members) + ')'
        op_count += max(0, len(members) - 1)
        s = _to_signed(coeff, width)
        parts.append(_format_coeff_term(coeff, term, width, not parts))
        if abs(s) != 1:
            op_count += 1
        if len(parts) > 1 or s == -1:
            op_count += 1
    if s0 != 0:
        parts.append(f' + {s0}' if s0 > 0 else f' - {-s0}')
        op_count += 1
    return ''.join(parts) or '0', op_count, None


def simplify_mba_expr(expr: str, width: int = 64, verify_samples: int = 64) -> dict[str, Any]:
    """Simplify a linear MBA expression over Z/(2^width Z) and independently verify equivalence."""
    if width not in (8, 16, 32, 64):
        raise ValueError(f'Unsupported bit width: {width}')
    tree = ast.parse(expr.strip(), mode='eval')
    vars_list, ops_before = _collect_vars_and_ops(tree)
    if len(vars_list) > 4:
        return {
            'ok': False,
            'schema': SCHEMA,
            'original': expr,
            'simplified': expr,
            'changed': False,
            'verified': False,
            'reason': f'too_many_variables ({len(vars_list)} > 4)',
        }

    # Evaluate on all 2^n boolean corners (bit-vector values 0 and 1, PLUS note that ~0 == m, ~1 == m-1!)
    n = len(vars_list)
    sig = []
    for row in range(1 << n):
        env = {vars_list[i]: ((row >> i) & 1) for i in range(n)}
        sig.append(_safe_eval_ast(tree, env, width))

    simplified_str, ops_after, canonical = _reconstruct_minimal_expr(vars_list, sig, width)
    simp_tree = ast.parse(simplified_str, mode='eval')

    # Independent verification across:
    # 1. All 2^n boolean corners
    # 2. All 2^n all-ones/zero corners ({0, 2^w - 1}^n)
    # 3. `verify_samples` deterministic pseudo-random full w-bit vectors (exercises carries!)
    rng = random.Random(0x165_2026)
    m = _mask(width)
    test_vectors: list[dict[str, int]] = []
    for row in range(1 << n):
        test_vectors.append({vars_list[i]: ((row >> i) & 1) for i in range(n)})
        test_vectors.append({vars_list[i]: (m if ((row >> i) & 1) else 0) for i in range(n)})
    edge_vals = [0, 1, 2, 0x5555555555555555 & m, 0xAAAAAAAAAAAAAAAA & m, (1 << (width - 1)) - 1, 1 << (width - 1), m - 1, m]
    for _ in range(verify_samples):
        test_vectors.append({v: rng.getrandbits(width) for v in vars_list})
    for ev in edge_vals[:min(8, len(edge_vals))]:
        test_vectors.append({v: ev for v in vars_list})

    mismatches = 0
    for vec in test_vectors:
        v_orig = _safe_eval_ast(tree, vec, width)
        v_simp = _safe_eval_ast(simp_tree, vec, width)
        if v_orig != v_simp:
            mismatches += 1
            break

    verified = mismatches == 0
    if not verified:
        return {
            'ok': True,
            'schema': SCHEMA,
            'original': expr,
            'simplified': expr,
            'changed': False,
            'verified': False,
            'width': width,
            'variables': vars_list,
            'operationsBefore': ops_before,
            'operationsAfter': ops_before,
            'reason': 'non_linear_mba_counterexample_rejected',
        }

    improved = ops_after < ops_before or len(simplified_str) < len(expr.strip())
    return {
        'ok': True,
        'schema': SCHEMA,
        'original': expr,
        'simplified': simplified_str if improved else expr.strip(),
        'changed': improved,
        'verified': True,
        'vectorsTested': len(test_vectors),
        'width': width,
        'variables': vars_list,
        'operationsBefore': ops_before,
        'operationsAfter': ops_after if improved else ops_before,
        'canonical': canonical,
        'proof': 'simba-mobius-boolean-lattice-plus-random-wbit-verification',
    }


def simplify_pcode_mba(analyzer, root, key_of, width_of, constant_of, known, normalized, semantic_key):
    """Attempt SiMBA algebraic linear MBA simplification on a Ghidra SSA P-code subgraph.

    Builds an AST over linear arithmetic + bitwise ops (depth <= 10, <= 32 ops, <= 4 leaves),
    runs exact SiMBA Möbius reduction + 64-vector w-bit verification, and returns a Ghidra
    proof dict when strictly fewer operations are required.
    """
    MBA_OPS = {'COPY', 'INT_ADD', 'INT_SUB', 'INT_MULT', 'INT_NEGATE', 'INT_2COMP', 'INT_AND', 'INT_OR', 'INT_XOR', 'INT_LEFT'}
    width = width_of(root)
    if width not in (8, 16, 32, 64):
        return None
    leaves: dict[Any, tuple[str, dict]] = {}
    leaf_nodes: dict[str, dict] = {}
    seen_ops: set[Any] = set()
    visiting: set[Any] = set()
    op_count = 0

    def build_expr(node, depth=0) -> str | None:
        nonlocal op_count
        if not analyzer.tick() or depth > 10 or len(seen_ops) > 32:
            return None
        if width_of(node) != width:
            return None
        node = normalized(node)
        if node is None:
            return None
        if node.get('kind') == 'constant':
            val = constant_of(node)
            if not known(val):
                return None
            return str(val & _mask(width))
        key = key_of(node)
        if key is None or key in visiting:
            return None
        op = analyzer.definitions.get(key)
        mnemonic = op.get('mnemonic') if op else None
        args = op.get('inputs', []) if op else []
        if mnemonic not in MBA_OPS or op.get('inputsTruncated') or op.get('outputOmitted'):
            sk = semantic_key(node)
            if sk is None:
                return None
            if sk not in leaves:
                if len(leaves) >= 4:
                    return None
                vname = f'v{len(leaves)}'
                leaves[sk] = (vname, node)
                leaf_nodes[vname] = node
            return leaves[sk][0]
        seen_ops.add(key)
        visiting.add(key)
        try:
            if mnemonic == 'COPY' and len(args) == 1:
                return build_expr(args[0], depth + 1)
            if mnemonic == 'INT_NEGATE' and len(args) == 1:
                sub = build_expr(args[0], depth + 1)
                if sub is None:
                    return None
                op_count += 1
                return f'(~({sub}))'
            if mnemonic == 'INT_2COMP' and len(args) == 1:
                sub = build_expr(args[0], depth + 1)
                if sub is None:
                    return None
                op_count += 1
                return f'(-({sub}))'
            if len(args) != 2:
                return None
            if mnemonic == 'INT_LEFT':
                sh = constant_of(args[1])
                if not known(sh) or sh < 0 or sh >= width:
                    return None
                lhs = build_expr(args[0], depth + 1)
                if lhs is None:
                    return None
                op_count += 1
                return f'(({lhs}) * {1 << sh})'
            if mnemonic == 'INT_MULT':
                c0, c1 = constant_of(args[0]), constant_of(args[1])
                if known(c0):
                    rhs = build_expr(args[1], depth + 1)
                    if rhs is None:
                        return None
                    op_count += 1
                    return f'({c0 & _mask(width)} * ({rhs}))'
                if known(c1):
                    lhs = build_expr(args[0], depth + 1)
                    if lhs is None:
                        return None
                    op_count += 1
                    return f'(({lhs}) * {c1 & _mask(width)})'
                return None  # Variable * variable is non-linear MBA
            lhs = build_expr(args[0], depth + 1)
            rhs = build_expr(args[1], depth + 1)
            if lhs is None or rhs is None:
                return None
            sym = {'INT_ADD': '+', 'INT_SUB': '-', 'INT_AND': '&', 'INT_OR': '|', 'INT_XOR': '^'}[mnemonic]
            op_count += 1
            return f'(({lhs}) {sym} ({rhs}))'
        finally:
            visiting.remove(key)

    expr_str = build_expr(root)
    if not expr_str or op_count < 2 or not leaves:
        return None
    res = simplify_mba_expr(expr_str, width=width, verify_samples=32)
    if not (res.get('ok') and res.get('verified') and res.get('changed')):
        return None
    if res['operationsAfter'] >= op_count:
        return None

    canon = res.get('canonical') or {}
    opcode = canon.get('opcode')
    replacement: dict[str, Any]
    if opcode == 'COPY' and 'constant' in canon:
        replacement = {'opcode': 'COPY', 'constant': hex(canon['constant'])}
    elif opcode in ('COPY', 'INT_NEGATE', 'INT_2COMP', 'INT_ADD', 'INT_SUB', 'INT_AND', 'INT_OR', 'INT_XOR') and canon.get('vars'):
        replacement = {'opcode': opcode, 'inputs': [leaf_nodes[vn] for vn in canon['vars']]}
    else:
        replacement = {'opcode': 'ALGEBRAIC_EXPR', 'expression': res['simplified'], 'variables': {vn: leaf_nodes[vn] for vn in res['variables']}}

    return {
        'width': width,
        'replacement': replacement,
        'simplifiedExpression': res['simplified'],
        'operationsBefore': op_count,
        'operationsAfter': res['operationsAfter'],
        'proof': 'simba-linear-mba-mobius-verified',
        'rule': 'simba-linear-mba',
        'vectorsTested': res['vectorsTested'],
        'scope': 'local equal-width SSA algebra modulo 2**width verified on all boolean corners plus random w-bit vectors',
    }


def main():
    raw_in = sys.stdin.read()
    req = json.loads(raw_in) if raw_in.strip() else {}
    try:
        expr = req.get('expression') or req.get('expr') or ''
        width = int(req.get('width') or 64)
        res = simplify_mba_expr(expr, width=width, verify_samples=int(req.get('verify_samples') or 64))
    except Exception as exc:
        res = {'ok': False, 'schema': SCHEMA, 'error': str(exc)}
    sys.stdout.write(json.dumps(res, ensure_ascii=False))


if __name__ == '__main__':
    main()
