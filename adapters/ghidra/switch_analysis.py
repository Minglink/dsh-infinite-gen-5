"""Bounded Ghidra switch evidence and explicit, host-gated jump overrides.

No engine is imported until an operation needs it.  Ghidra's BasicOverride stores
destinations, not a user's case labels or a separately classified default edge.
The worker remains the only transaction, revision, and persistence owner.
"""


def _integer(value, key, minimum, maximum):
    if isinstance(value, bool) or isinstance(value, float):
        raise ValueError(key + ' must be an integer')
    try:
        parsed = int(value, 0) if isinstance(value, str) and value.lower().startswith(('0x', '-0x')) else int(value)
    except (ValueError, TypeError, OverflowError) as error:
        raise ValueError(key + ' must be an integer') from error
    if parsed < minimum or parsed > maximum:
        raise ValueError(key + ' is outside the supported range')
    return parsed


def _boolean(params, key, default=False):
    value = params.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(key + ' must be a boolean')
    return value


def _precise_integer(value):
    # JSON consumers use doubles; large user-specified case indices must not
    # silently change while travelling through the host and workbench.
    return value if -(1 << 53) < value < 1 << 53 else str(value)


def _address_text(address):
    if not address.getAddressSpace().isMemorySpace():
        return str(address)
    return '0x' + (str(address.toString(False)).lstrip('0') or '0')


def _address_number(address):
    space = address.getAddressSpace()
    if not space.isMemorySpace():
        raise ValueError('switch addresses must identify loaded memory')
    return int(address.getOffset()) & ((1 << int(space.getSize())) - 1)


def _table_record(table, max_cases):
    addresses = table.getCases()
    labels = table.getLabelValues()
    # Java JumpTable.decode omits the label entry for an unlabelled destination,
    # rather than inserting null.  Zipping unequal arrays would shift labels.
    mapped = len(addresses) == len(labels)
    count = min(len(addresses), max_cases)
    cases = [{'target': _address_text(addresses[index]),
              'values': [int(labels[index])] if mapped else [],
              'labelKnown': mapped} for index in range(count)]
    loads = table.getLoadTables()
    return {'ea': _address_text(table.getSwitchAddress()), 'ncases': len(addresses),
            'cases': cases, 'labelValues': [int(labels[index]) for index in range(min(len(labels), max_cases))],
            'labelsMapped': mapped, 'labelBits': 32, 'labelSignedness': 'unknown',
            'labelPrecision': 'Ghidra Java Integer view; original 64-bit case values may be truncated',
            'default': None, 'defaultUnknown': True,
            'loadTables': [{'ea': _address_text(loads[index].getAddress()),
                            'element_size': int(loads[index].getSize()),
                            'table_entries': int(loads[index].getNum())} for index in range(min(len(loads), 32))],
            'loadTablesTruncated': len(loads) > 32,
            'truncated': len(addresses) > max_cases or len(labels) > max_cases,
            'source': 'Ghidra HighFunction.getJumpTables',
            'note': 'The Java API does not expose a reliable separately classified default branch.'}


def _jump_tables(worker, params):
    function, result = worker.decompile(params)
    high = result.getHighFunction()
    if high is None:
        raise ValueError('Ghidra decompilation did not return a HighFunction')
    return function, high.getJumpTables()


def read_switches(worker, params):
    """Read the containing function's real decompiler jump-table metadata."""
    worker.require()
    exact = _boolean(params, 'exact')
    limit = _integer(params.get('limit', 128), 'limit', 1, 1024)
    max_cases = _integer(params.get('max_cases', 2048), 'max_cases', 1, 65535)
    address = worker.address(params)
    function, tables = _jump_tables(worker, params)
    selected = [table for table in tables if not exact or table.getSwitchAddress() == address]
    records = []
    remaining = max_cases
    for table in selected[:limit]:
        record = _table_record(table, remaining)
        records.append(record)
        remaining -= len(record['cases'])
    return {'ok': True, 'engine': 'Ghidra', 'ea': _address_text(address),
            'func': str(function.getName()), 'functionEa': _address_text(function.getEntryPoint()),
            'total': len(selected), 'switches': records,
            'truncated': len(selected) > limit or any(record['truncated'] for record in records),
            'revision': worker.revision, 'caseBudget': max_cases,
            'caseBudgetScope': 'all returned switch tables combined',
            'defaultClassification': 'unavailable in the Java JumpTable API'}


def _memory_address(worker, value, key):
    if value in (None, ''):
        raise ValueError(key + ' is required')
    address = worker.address({'ea': value})
    default_space = worker.program.getAddressFactory().getDefaultAddressSpace()
    if address.getAddressSpace() != default_space or not default_space.isMemorySpace():
        raise ValueError(key + ' must be in the default memory address space')
    return address


def _target_from_number(worker, value, space):
    if value < 0 or value >= 1 << int(space.getSize()):
        raise ValueError('jump-table target arithmetic overflows the address space')
    address = worker.program.getAddressFactory().getAddress(format(value, 'x'))
    if address is None or address.getAddressSpace() != space:
        raise ValueError('jump-table target is outside the default address space')
    return address


def _validate_target(worker, target):
    block = worker.program.getMemory().getBlock(target)
    if block is None or not block.isExecute() or not block.isInitialized():
        raise ValueError('switch target ' + _address_text(target) + ' is outside initialized executable memory')
    if worker.program.getListing().getInstructionAt(target) is None:
        raise ValueError('switch target ' + _address_text(target) + ' must identify an existing instruction')


def repair_switch(worker, params):
    """Preview, or commit a validated destination override through worker.commit.

    The host's normal ig5_switch_repair approval gate is mandatory for apply.
    This internal worker adapter neither acquires nor bypasses approval.
    """
    worker.require()
    apply = _boolean(params, 'apply')
    if _boolean(params, 'create_instructions'):
        raise ValueError('Ghidra switch repair requires existing destination instructions; create_instructions is unsupported')
    action = str(params.get('action', 'rebuild'))
    if action not in ('rebuild', 'define'):
        raise ValueError('action must be rebuild or define')
    address = _memory_address(worker, params.get('ea'), 'ea')
    function = worker.function({'ea': _address_text(address)})
    instruction = worker.program.getListing().getInstructionAt(address)
    if instruction is None or not instruction.getFlowType().isJump() or not instruction.getFlowType().isComputed():
        raise ValueError('switch ea must identify an existing computed jump instruction')
    _validate_target(worker, address)
    source = {'ea': _address_text(address), 'default': None, 'defaultUnknown': True}
    if action == 'rebuild':
        _, tables = _jump_tables(worker, {'ea': _address_text(address), **({'timeout': params['timeout']} if 'timeout' in params else {})})
        matching = [table for table in tables if table.getSwitchAddress() == address]
        if len(matching) != 1:
            raise ValueError('one recognized switch is required at ea; use define with an explicit table layout')
        source = _table_record(matching[0], 4096)
        if source['truncated']:
            raise ValueError('recognized switch exceeds the repair destination budget')
        destinations = list(matching[0].getCases())
    else:
        table = _memory_address(worker, params.get('table') if params.get('table') is not None else params.get('jumps'), 'table')
        count = _integer(params.get('ncases'), 'ncases', 1, 4096)
        width = _integer(params.get('element_size'), 'element_size', 1, 8)
        if width not in (1, 2, 4, 8):
            raise ValueError('element_size must be 1, 2, 4, or 8')
        lowcase = _integer(params.get('lowcase', 0), 'lowcase', -(1 << 63), (1 << 63) - 1)
        shift = _integer(params.get('shift', 0), 'shift', 0, 3)
        signed = _boolean(params, 'signed')
        relative = _boolean(params, 'relative')
        subtract = _boolean(params, 'subtract')
        base_value = params.get('elbase') if params.get('elbase') is not None else params.get('relative_base')
        if (relative or subtract) and base_value is None:
            raise ValueError('relative or subtract tables require an explicit elbase')
        base = _address_number(_memory_address(worker, base_value, 'elbase')) if base_value is not None else 0
        bits = int(table.getAddressSpace().getSize())
        if _address_number(table) + count * width > 1 << bits:
            raise ValueError('the complete jump table overflows the address space')
        raw = worker.read_bytes(table, count * width)
        if len(raw) != count * width:
            raise ValueError('the complete jump table must contain readable database bytes')
        order = 'big' if worker.program.getLanguage().isBigEndian() else 'little'
        destinations = []
        cases = []
        for index in range(count):
            entry = int.from_bytes(raw[index * width:(index + 1) * width], order, signed=signed) << shift
            target = _target_from_number(worker, base - entry if subtract else base + entry, table.getAddressSpace())
            destinations.append(target)
            # These values are the user's requested layout, not recovered labels.
            cases.append({'target': _address_text(target), 'requestedValues': [_precise_integer(lowcase + index)]})
        source = {**source, 'jumps': _address_text(table), 'ncases': count, 'element_size': width,
                  'lowcase': _precise_integer(lowcase), 'shift': shift, 'signed': signed, 'byteOrder': order,
                  'elbase': _address_text(_memory_address(worker, base_value, 'elbase')) if base_value is not None else None,
                  'cases': cases, 'source': 'explicit direct-table bytes'}
        default_value = params.get('default') if params.get('default') is not None else params.get('default_ea')
        if default_value is not None:
            default = _memory_address(worker, default_value, 'default')
            destinations.append(default)
            source['requestedDefault'] = _address_text(default)
    if not destinations:
        raise ValueError('the switch layout yields no destinations')
    unique = []
    seen = set()
    for target in destinations:
        _validate_target(worker, target)
        text = _address_text(target)
        if text not in seen:
            seen.add(text)
            unique.append(target)
    preview = {'ok': True, 'engine': 'Ghidra', 'action': action, 'applied': False,
               'ea': _address_text(address), 'switch': source,
               'targets': [_address_text(target) for target in unique], 'created_instructions': [],
               'labelsPersisted': False, 'defaultMetadataPersisted': False,
               'overrideKind': 'destination-set', 'revision': worker.revision,
               'note': 'BasicOverride stores validated destinations; decompiler recovery determines case values. '
                       'A requested default is an additional destination, not a persisted default classification.'}
    if not apply:
        return preview
    from java.util import ArrayList
    from ghidra.program.model.pcode import JumpTable
    from ghidra.program.model.symbol import RefType, SourceType
    from ghidra.app.cmd.function import CreateFunctionCmd

    def write():
        native_destinations = ArrayList()
        for target in unique:
            native_destinations.add(target)
        JumpTable(address, native_destinations, True, 0).writeOverride(function)
        removed = []
        for reference in instruction.getReferencesFrom():
            kind = reference.getReferenceType()
            if kind.isJump() and kind.isComputed() and _address_text(reference.getToAddress()) not in seen:
                removed.append(_address_text(reference.getToAddress()))
                worker.program.getReferenceManager().delete(reference)
        for target in unique:
            existing = instruction.getReferencesFrom()
            if not any(reference.getToAddress() == target and reference.getReferenceType().isJump()
                       and reference.getReferenceType().isComputed()
                       for reference in existing):
                instruction.addOperandReference(0, target, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED)
        CreateFunctionCmd.fixupFunctionBody(worker.program, function, worker.monitor(params))
        return {**preview, 'applied': True, 'referencesAddedOrPresent': len(unique),
                'removedStaleComputedJumpReferences': removed,
                'undoScope': 'worker native session undo; expires at save/close'}

    return worker.commit('switch_repair', params, write)


def _node_width(node):
    if not isinstance(node, dict):
        return None
    size = node.get('size')
    return size * 8 if isinstance(size, int) and not isinstance(size, bool) and 1 <= size <= 8 else None


def _node_key(node):
    if not isinstance(node, dict) or node.get('kind') == 'constant' or not _node_width(node):
        return None
    identity = node.get('id')
    if isinstance(identity, bool) or not isinstance(identity, int) or identity < 0:
        return None
    return identity, node.get('space'), node['size']


def _const_int(node):
    width = _node_width(node)
    if not width or node.get('kind') != 'constant' or node.get('valueComplete') is False or node.get('offsetOnly'):
        return None
    value = node.get('value')
    if not isinstance(value, str) or not value.lower().startswith('0x'):
        return None
    try:
        number = int(value, 16)
    except ValueError:
        return None
    return number if 0 <= number < (1 << width) else None


def _signed_int(value, bits):
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _fmt_signed_hex(value):
    return '-0x%x' % (-value) if value < 0 else '0x%x' % value


def _compact_node(node):
    if not isinstance(node, dict):
        return None
    row = {'kind': node.get('kind'), 'space': node.get('space'),
           'size': node.get('size'), 'widthBits': _node_width(node)}
    if node.get('kind') == 'constant':
        c = _const_int(node)
        row['value'] = hex(c) if c is not None else node.get('value')
    else:
        row['id'] = node.get('id')
        row['offset'] = node.get('offset')
    return row


def _unwrap_node(defs, node, max_depth=12):
    cur, sign_ext, zero_ext, trunc_slice, truncated = node, False, False, False, False
    seen = set()
    for _ in range(max_depth):
        k = _node_key(cur)
        if k is None or k in seen:
            break
        seen.add(k)
        op = defs.get(k)
        if not op or op.get('inputsTruncated') or op.get('outputOmitted'):
            break
        args, code = op.get('inputs', []), op.get('mnemonic')
        if code == 'COPY' and len(args) == 1 and _node_width(args[0]) == _node_width(cur):
            cur = args[0]
        elif code == 'INT_ZEXT' and len(args) == 1 and _node_width(args[0]):
            zero_ext, cur = True, args[0]
        elif code == 'INT_SEXT' and len(args) == 1 and _node_width(args[0]):
            sign_ext, cur = True, args[0]
        elif code == 'SUBPIECE' and len(args) == 2 and _const_int(args[1]) == 0 and _node_width(args[0]):
            trunc_slice, cur = True, args[0]
        else:
            return cur, sign_ext, zero_ext, trunc_slice, truncated
    if _node_key(cur) in defs:
        truncated = True
    return cur, sign_ext, zero_ext, trunc_slice, truncated


def _match_scaled(defs, node, max_depth):
    cur = _unwrap_node(defs, node, max_depth)[0]
    op = defs.get(_node_key(cur))
    if not op or op.get('inputsTruncated') or op.get('outputOmitted'):
        return cur, 1, False
    args, code = op.get('inputs', []), op.get('mnemonic')
    if code == 'INT_MULT' and len(args) == 2:
        c0, c1 = _const_int(args[0]), _const_int(args[1])
        if c0 is not None and 0 < c0 <= 65536 and c1 is None:
            return _unwrap_node(defs, args[1], max_depth)[0], c0, True
        if c1 is not None and 0 < c1 <= 65536 and c0 is None:
            return _unwrap_node(defs, args[0], max_depth)[0], c1, True
    if code == 'INT_LEFT' and len(args) == 2:
        shift = _const_int(args[1])
        if shift is not None and 0 <= shift <= 16:
            return _unwrap_node(defs, args[0], max_depth)[0], 1 << shift, True
    return cur, 1, False


def decompose_indexed_slot_pcode(defs, address_node, max_depth=16):
    """Decompose a Ghidra p-code address expression into base + index*scale + offset."""
    max_depth = max(1, min(int(max_depth), 16))
    if not isinstance(address_node, dict):
        return {'valid': False, 'rawAddress': None, 'base': None, 'index': None,
                'scale': 1, 'offset': '0x0', 'isIndexed': False, 'truncated': False}
    offset, truncated, terms, expanded = 0, False, [], set()
    stack = [(address_node, 1, 0)]
    while stack:
        node, sign, depth = stack.pop()
        if not isinstance(node, dict):
            continue
        c = _const_int(node)
        if c is not None:
            offset += sign * _signed_int(c, _node_width(node) or 64)
            continue
        cur, _, _, _, cut = _unwrap_node(defs, node, max(1, max_depth - depth))
        truncated |= cut
        c_after = _const_int(cur)
        if c_after is not None:
            offset += sign * _signed_int(c_after, _node_width(cur) or 64)
            continue
        k = _node_key(cur)
        op = defs.get(k) if k is not None else None
        if depth < max_depth and k is not None and op and k not in expanded and not op.get('inputsTruncated') and not op.get('outputOmitted'):
            args, code = op.get('inputs', []), op.get('mnemonic')
            if code in ('INT_ADD', 'PTRSUB') and len(args) == 2:
                expanded.add(k)
                stack.append((args[1], sign, depth + 1))
                stack.append((args[0], sign, depth + 1))
                continue
            if code == 'INT_SUB' and len(args) == 2:
                expanded.add(k)
                stack.append((args[1], -sign, depth + 1))
                stack.append((args[0], sign, depth + 1))
                continue
            if code == 'PTRADD' and len(args) == 3:
                elem = _const_int(args[2])
                if elem is not None and 0 < elem <= 65536:
                    expanded.add(k)
                    terms.append((_unwrap_node(defs, args[1], max_depth)[0], sign, elem, True))
                    stack.append((args[0], sign, depth + 1))
                    continue
        elif depth >= max_depth and op and op.get('mnemonic') in ('INT_ADD', 'INT_SUB', 'PTRADD', 'PTRSUB'):
            truncated = True
        idx_node, scale, scaled = _match_scaled(defs, cur, max_depth)
        terms.append((idx_node, sign, scale, scaled))
    if not terms:
        return {'valid': True, 'rawAddress': _compact_node(address_node),
                'base': {'kind': 'constant', 'space': 'const', 'size': address_node.get('size', 8),
                         'widthBits': _node_width(address_node) or 64, 'value': _fmt_signed_hex(offset)},
                'index': None, 'scale': 1, 'offset': '0x0', 'isIndexed': False, 'truncated': truncated}
    if len(terms) == 1:
        base_term, index_term = terms[0], None
    else:
        scaled_indices = [i for i, t in enumerate(terms) if t[3]]
        if scaled_indices:
            idx_pos = scaled_indices[0]
            index_term = terms[idx_pos]
            base_term = next((t for i, t in enumerate(terms) if i != idx_pos), None)
        else:
            reg_pos = next((i for i, t in enumerate(terms) if isinstance(t[0], dict) and t[0].get('kind') in ('register', 'stack')), 0)
            base_term = terms[reg_pos]
            index_term = next((t for i, t in enumerate(terms) if i != reg_pos), None)
    return {'valid': base_term is not None, 'rawAddress': _compact_node(address_node),
            'base': _compact_node(base_term[0]) if base_term else None,
            'index': _compact_node(index_term[0]) if index_term else None,
            'scale': (index_term[1] * index_term[2]) if index_term else 1,
            'offset': _fmt_signed_hex(offset), 'isIndexed': index_term is not None,
            'extraTerms': max(0, len(terms) - (2 if index_term else 1)), 'truncated': truncated}


def summarize_case_effects_pcode(graph, block_ids=None, max_depth=16, max_items=256):
    """Pure read-only Ghidra p-code case effect summary (mirrors source/vm_effect_summary.js)."""
    if not isinstance(graph, dict) or graph.get('representation') != 'Ghidra p-code' or not isinstance(graph.get('blocks'), list):
        raise ValueError('Bounded Ghidra p-code graph required')
    if len(graph['blocks']) > 128:
        raise ValueError('Graph exceeds 128 blocks')
    blocks, defs, total_ops = {}, {}, 0
    for blk in graph['blocks']:
        blocks[blk['id']] = blk
        for op in blk.get('instructions', []):
            total_ops += 1
            if total_ops > 2048:
                raise ValueError('Graph exceeds 2048 operations')
            k = _node_key(op.get('output'))
            if k is not None:
                if k in defs:
                    raise ValueError('Duplicate SSA definition in p-code graph')
                defs[k] = op
    selected = list(dict.fromkeys(block_ids)) if block_ids is not None else list(blocks.keys())
    present = [bid for bid in selected if bid in blocks]
    missing = [bid for bid in selected if bid not in blocks]
    stores, loads, reg_writes, calls, branches, returns, indirects = [], [], [], [], [], [], []
    truncated = False
    cap = max(1, min(int(max_items), 256))

    def add(bucket, item):
        nonlocal truncated
        if len(bucket) < cap:
            bucket.append(item)
        else:
            truncated = True

    def expr_root(node):
        if not isinstance(node, dict):
            return {'raw': None, 'coreOpcode': 'UNKNOWN', 'resultBits': None, 'operands': [], 'loadSlot': None}
        cur, s_ext, z_ext, t_slice, _ = _unwrap_node(defs, node, min(max_depth, 12))
        op = defs.get(_node_key(cur))
        if not op:
            return {'raw': _compact_node(node), 'coreNode': _compact_node(cur),
                    'coreOpcode': 'CONST' if cur.get('kind') == 'constant' else 'LEAF',
                    'resultBits': _node_width(node), 'signExtended': s_ext,
                    'zeroExtended': z_ext, 'truncatedSlice': t_slice, 'operands': [], 'loadSlot': None}
        args = op.get('inputs', [])
        load_slot = decompose_indexed_slot_pcode(defs, args[1], max_depth) if op.get('mnemonic') == 'LOAD' and len(args) >= 2 else None
        operands = []
        for arg in args[:4]:
            au = _unwrap_node(defs, arg, 6)[0]
            aop = defs.get(_node_key(au))
            a_load = decompose_indexed_slot_pcode(defs, aop['inputs'][1], max_depth) if aop and aop.get('mnemonic') == 'LOAD' and len(aop.get('inputs', [])) >= 2 else None
            operands.append({'node': _compact_node(au), 'fromOpcode': aop.get('mnemonic') if aop else None, 'loadSlot': a_load})
        return {'raw': _compact_node(node), 'coreNode': _compact_node(cur), 'coreOpcode': op.get('mnemonic'),
                'resultBits': _node_width(node), 'signExtended': s_ext, 'zeroExtended': z_ext,
                'truncatedSlice': t_slice, 'operands': operands, 'loadSlot': load_slot}

    for bid in present:
        blk = blocks[bid]
        for op in blk.get('instructions', []):
            code, args = op.get('mnemonic'), op.get('inputs', [])
            if code == 'STORE' and len(args) >= 3:
                add(stores, {'block': bid, 'instruction': op.get('index'), 'ea': op.get('ea'),
                             'widthBits': _node_width(args[2]),
                             'slot': decompose_indexed_slot_pcode(defs, args[1], max_depth),
                             'valueSummary': expr_root(args[2])})
            elif code == 'LOAD' and len(args) >= 2:
                add(loads, {'block': bid, 'instruction': op.get('index'), 'ea': op.get('ea'),
                            'widthBits': _node_width(op.get('output')), 'output': _compact_node(op.get('output')),
                            'slot': decompose_indexed_slot_pcode(defs, args[1], max_depth)})
            elif code in ('CALL', 'CALLIND'):
                add(calls, {'block': bid, 'instruction': op.get('index'), 'ea': op.get('ea'),
                            'opcode': code, 'target': expr_root(args[0]) if args else None,
                            'argCount': max(0, len(args) - 1), 'output': _compact_node(op.get('output'))})
            elif code == 'CBRANCH' and len(args) >= 2:
                add(branches, {'block': bid, 'instruction': op.get('index'), 'ea': op.get('ea'),
                               'trueSuccessor': blk.get('trueSuccessor'), 'falseSuccessor': blk.get('falseSuccessor'),
                               'condition': expr_root(args[1])})
            elif code == 'RETURN':
                add(returns, {'block': bid, 'instruction': op.get('index'), 'ea': op.get('ea'),
                              'returnValues': [expr_root(a) for a in args[1:4]]})
            elif code == 'BRANCHIND':
                add(indirects, {'block': bid, 'instruction': op.get('index'), 'ea': op.get('ea'),
                                'target': expr_root(args[0]) if args else None})
            out = op.get('output')
            if isinstance(out, dict) and out.get('kind') == 'register' and code != 'MULTIEQUAL':
                add(reg_writes, {'block': bid, 'instruction': op.get('index'), 'ea': op.get('ea'),
                                 'opcode': code, 'output': _compact_node(out), 'valueSummary': expr_root(out)})

    return {'schema': 'ig5-case-effect-summary-v1', 'version': '20261121-effect-summary-1',
            'blocks': present, 'missingBlocks': missing, 'stores': stores, 'loads': loads,
            'registerWrites': reg_writes, 'calls': calls, 'condBranches': branches,
            'returns': returns, 'indirectBranches': indirects,
            'counts': {'blocks': len(present), 'stores': len(stores), 'loads': len(loads),
                       'registerWrites': len(reg_writes), 'calls': len(calls),
                       'condBranches': len(branches), 'returns': len(returns),
                       'indirectBranches': len(indirects)},
            'truncated': truncated, 'wholeFunctionRecovered': False,
            'handlerSemanticsProved': False, 'nativeTargetExecuted': False, 'databaseModified': False}
