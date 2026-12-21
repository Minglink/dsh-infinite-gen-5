"""Extended YARA & optional native `yara_x` matching engine for IG5.

Kept separate from `worker/rule_match.py` so the strict restricted-subset unit tests
continue to verify fail-closed behavior while callers opting into `yara_mode='extended'`
gain full modern YARA capabilities:
- Native `yara_x` (VirusTotal Rust YARA-X) when installed;
- Pure-Python extended fallback supporting `fullword`, `xor` / `xor(lo-hi)`,
  regex `/pattern/i`, hex bounded jumps `[n-m]`, hex alternatives `( 01 | 02 )`,
  occurrence counts `#id`, `filesize`, `N of ($prefix*)`, and boolean expressions.
"""
from __future__ import annotations

import re
from typing import Any


SCHEMA = 'ig5.yaraExtended.v1'


def _try_native_yarax(source: str, buffers: list[tuple[str, int, bytes]]) -> dict[str, Any] | None:
    try:
        import yara_x  # type: ignore
    except Exception:
        return None
    compiler = yara_x.Compiler()
    compiler.add_source(source)
    rules = compiler.build()
    scanner = yara_x.Scanner(rules)
    matches = []
    total_bytes = 0
    for seg_name, base_ea, data in buffers:
        total_bytes += len(data)
        res = scanner.scan(data)
        for rule in res.matching_rules:
            hits = []
            for pat in rule.patterns:
                for m in pat.matches:
                    hits.append({'id': pat.identifier, 'ea': hex(base_ea + m.offset), 'size': m.length, 'segment': seg_name})
            matches.append({'rule': rule.identifier, 'namespace': rule.namespace, 'hits': hits[:64]})
    return {'schema': SCHEMA, 'engine': 'yara-x-native', 'bytesScanned': total_bytes, 'matches': matches}


def _hex_body_to_regex(body: str) -> bytes:
    """Convert YARA hex pattern body (wildcards, jumps [n-m], alternatives (a|b)) to bytes regex."""
    tokens = re.findall(r'\[\s*\d+(?:\s*-\s*\d+)?\s*\]|\(|\)|\||[0-9a-fA-F?]{2}', body)
    parts: list[bytes] = []
    for tok in tokens:
        if tok in ('(', ')', '|'):
            parts.append(tok.encode('ascii'))
        elif tok.startswith('['):
            inner = tok[1:-1].strip()
            if '-' in inner:
                lo, hi = [int(x.strip()) for x in inner.split('-', 1)]
                parts.append(f'.{{{lo},{hi}}}'.encode('ascii'))
            else:
                n = int(inner)
                parts.append(f'.{{{n}}}'.encode('ascii'))
        elif tok == '??':
            parts.append(b'.')
        elif '?' in tok:
            if tok[0] == '?':
                lo = int(tok[1], 16)
                choices = b'|'.join(re.escape(bytes([(hi << 4) | lo])) for hi in range(16))
            else:
                hi = int(tok[0], 16)
                choices = b'|'.join(re.escape(bytes([(hi << 4) | lo])) for lo in range(16))
            parts.append(b'(?:' + choices + b')')
        else:
            parts.append(re.escape(bytes([int(tok, 16)])))
    return b''.join(parts)


def _decode_quoted(raw: str) -> bytes:
    out = bytearray()
    i = 0
    while i < len(raw):
        if raw[i] == '\\' and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt in {'n': 10, 'r': 13, 't': 9, '0': 0, '\\': 92, '"': 34}:
                out.append({'n': 10, 'r': 13, 't': 9, '0': 0, '\\': 92, '"': 34}[nxt])
                i += 2
                continue
            if nxt == 'x' and i + 3 < len(raw):
                out.append(int(raw[i + 2:i + 4], 16))
                i += 4
                continue
        out.extend(raw[i].encode('utf-8'))
        i += 1
    return bytes(out)


def _strip_yara_comments(source: str) -> str:
    """Strip // and /* */ comments while preserving string literals (e.g. https://...) and regexes."""
    token_re = re.compile(r'"(?:\\.|[^"\\])*"|/(?:\\.|[^/\n\\])*/|//[^\n]*|/\*[\s\S]*?\*/')

    def repl(m):
        tok = m.group(0)
        if tok.startswith('//') or tok.startswith('/*'):
            return ''
        return tok

    return token_re.sub(repl, source)


def _iter_rule_blocks(cleaned: str):
    """Extract (rule_name, tags_str, body_str) with brace balancing (handles single-line & multi-line rules)."""
    hdr_re = re.compile(r'\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Za-z0-9_\s-]+))?\{')
    pos = 0
    n = len(cleaned)
    while pos < n:
        m = hdr_re.search(cleaned, pos)
        if not m:
            break
        rname = m.group(1)
        tags = (m.group(2) or '').strip()
        i = m.end()
        depth = 1
        in_str = False
        while i < n and depth > 0:
            ch = cleaned[i]
            if in_str:
                if ch == '\\':
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == '{':
                    depth += 1
                elif ch == '}':
                    depth -= 1
                    if depth == 0:
                        yield rname, tags, cleaned[m.end():i]
                        pos = i + 1
                        break
            i += 1
        else:
            break


def _parse_rules(source: str) -> list[dict[str, Any]]:
    cleaned = _strip_yara_comments(source)
    rules = []
    for rname, tags_str, body in _iter_rule_blocks(cleaned):
        tags = tags_str.split()
        strings_part = ''
        cond_part = 'any of them'
        sm = re.search(r'strings\s*:([\s\S]*?)condition\s*:([\s\S]+)$', body)
        if sm:
            strings_part, cond_part = sm.group(1), sm.group(2).strip()
        else:
            cm = re.search(r'condition\s*:([\s\S]+)$', body)
            if cm:
                cond_part = cm.group(1).strip()
        compiled_strings = []
        # Split on newlines or before subsequent `$id =` entries so single-line rules work too
        raw_defs = re.split(r'(?:\r?\n)+|(?=\s+\$[A-Za-z0-9_]+\s*=)', strings_part)
        for line in raw_defs:
            line = line.strip()
            if not line or not line.startswith('$'):
                continue
            pm = re.match(r'^(\$[A-Za-z0-9_]+)\s*=\s*(.+)$', line)
            if not pm:
                continue
            sid, rhs = pm.group(1), pm.group(2).strip()
            patterns: list[tuple[re.Pattern, str]] = []
            if rhs.startswith('{'):
                end = rhs.rfind('}')
                rx = _hex_body_to_regex(rhs[1:end])
                patterns.append((re.compile(rx, re.DOTALL), 'hex'))
            elif rhs.startswith('/'):
                end = rhs.rfind('/')
                body_rx = rhs[1:end]
                mods = rhs[end + 1:].strip()
                flags = re.DOTALL | (re.IGNORECASE if 'i' in mods else 0)
                patterns.append((re.compile(body_rx.encode('utf-8'), flags), 'regex'))
            elif rhs.startswith('"'):
                # Find closing unescaped quote
                j = 1
                while j < len(rhs):
                    if rhs[j] == '\\':
                        j += 2
                        continue
                    if rhs[j] == '"':
                        break
                    j += 1
                raw_bytes = _decode_quoted(rhs[1:j])
                mods = rhs[j + 1:].strip().lower()
                nocase = 'nocase' in mods
                fullword = 'fullword' in mods
                wide = 'wide' in mods
                ascii_flag = ('ascii' in mods) or (not wide)
                xor_match = re.search(r'xor(?:\(\s*(0x[0-9a-f]+|\d+)\s*-\s*(0x[0-9a-f]+|\d+)\s*\))?', mods)
                flags = re.IGNORECASE if nocase else 0

                def _wrap_fw(rx_bytes: bytes) -> bytes:
                    return (b'(?<![A-Za-z0-9_])' + rx_bytes + b'(?![A-Za-z0-9_])') if fullword else rx_bytes

                base_variants = []
                if ascii_flag:
                    base_variants.append(('ascii', raw_bytes))
                if wide:
                    base_variants.append(('wide', raw_bytes.decode('latin1').encode('utf-16le')))
                if xor_match:
                    lo = int(xor_match.group(1), 0) if xor_match.group(1) else 0
                    hi = int(xor_match.group(2), 0) if xor_match.group(2) else 255
                    for enc, vb in base_variants:
                        for k in range(max(0, lo), min(255, hi) + 1):
                            xb = bytes(b ^ k for b in vb)
                            patterns.append((re.compile(_wrap_fw(re.escape(xb)), flags), f'{enc}-xor-{hex(k)}'))
                else:
                    for enc, vb in base_variants:
                        patterns.append((re.compile(_wrap_fw(re.escape(vb)), flags), enc))
            compiled_strings.append({'id': sid, 'patterns': patterns})
        rules.append({'id': rname, 'tags': tags, 'strings': compiled_strings, 'condition': cond_part})
    return rules


def _eval_condition(cond: str, counts: dict[str, int], filesize: int) -> bool:
    expr = cond.strip()
    # Expand quantifiers: all/any/N of them | ($p*) | ($a, $b, $c*)
    def repl_of(m):
        quant, target = m.group(1).strip(), m.group(2).strip()
        if target == 'them':
            pool = list(counts.values())
        else:
            inner = target.strip('()')
            pool = []
            for item in inner.split(','):
                tok = item.strip()
                if not tok:
                    continue
                if tok.endswith('*'):
                    prefix = tok[:-1]
                    pool.extend(v for k, v in counts.items() if k.startswith(prefix))
                else:
                    pool.append(counts.get(tok, 0))
        matched_n = sum(1 for v in pool if v > 0)
        if quant == 'all':
            return 'True' if pool and matched_n == len(pool) else 'False'
        if quant == 'any':
            return 'True' if matched_n >= 1 else 'False'
        return 'True' if matched_n >= int(quant) else 'False'

    expr = re.sub(r'\b(all|any|\d+)\s+of\s+(them|\([^)]+\))', repl_of, expr)
    # Replace #id with occurrence count
    expr = re.sub(r'#([A-Za-z0-9_]+)', lambda m: str(counts.get('$' + m.group(1), 0)), expr)
    # Replace $id with boolean presence
    expr = re.sub(r'(\$[A-Za-z0-9_]+)', lambda m: 'True' if counts.get(m.group(1), 0) > 0 else 'False', expr)
    # Replace filesize and size suffixes (KB/MB)
    expr = re.sub(r'\bfilesize\b', str(filesize), expr)
    expr = re.sub(r'\b(\d+)\s*KB\b', lambda m: str(int(m.group(1)) * 1024), expr, flags=re.IGNORECASE)
    expr = re.sub(r'\b(\d+)\s*MB\b', lambda m: str(int(m.group(1)) * 1024 * 1024), expr, flags=re.IGNORECASE)
    expr = re.sub(r'\btrue\b', 'True', expr)
    expr = re.sub(r'\bfalse\b', 'False', expr)
    # Safe token allowlist before evaluating boolean/numeric expression
    if not re.fullmatch(r'[\s0-9()<>!=&|+\-*/a-zA-Z]+', expr):
        raise ValueError(f'Unsupported condition expression: {cond}')
    allowed_words = {'True', 'False', 'and', 'or', 'not'}
    for word in re.findall(r'[A-Za-z_]+', expr):
        if word not in allowed_words:
            raise ValueError(f'Disallowed identifier in condition: {word}')
    return bool(eval(expr, {'__builtins__': {}}, {}))  # noqa: S307 (strictly allowlisted grammar)


def scan_extended_yara(source: str, buffers: list[tuple[str, int, bytes]], *, filesize: int | None = None) -> dict[str, Any]:
    """Scan memory/file buffers using native `yara_x` if installed, else built-in extended YARA."""
    native = _try_native_yarax(source, buffers)
    if native is not None:
        return native
    rules = _parse_rules(source)
    if not rules:
        raise ValueError('No valid YARA rules parsed')
    total_bytes = sum(len(b) for _, _, b in buffers)
    fsize = total_bytes if filesize is None else filesize
    matches = []
    for rule in rules:
        counts: dict[str, int] = {s['id']: 0 for s in rule['strings']}
        hits: list[dict[str, Any]] = []
        for s in rule['strings']:
            sid = s['id']
            for seg_name, base_ea, data in buffers:
                for rx, variant in s['patterns']:
                    for m in rx.finditer(data):
                        counts[sid] += 1
                        if len(hits) < 64:
                            hits.append({'id': sid, 'variant': variant, 'ea': hex(base_ea + m.start()), 'size': m.end() - m.start(), 'segment': seg_name})
                        if counts[sid] >= 256:
                            break
        if _eval_condition(rule['condition'], counts, fsize):
            matches.append({'rule': rule['id'], 'tags': rule['tags'], 'counts': counts, 'hits': hits})
    return {'schema': SCHEMA, 'engine': 'ig5-yara-extended-v1', 'bytesScanned': total_bytes, 'matches': matches}
