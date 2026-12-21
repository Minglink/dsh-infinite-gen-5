// Tenet / TTD-inspired Time-Travel Trace Explorer.
// Layer: analysis (pure JS, zero external deps).

function parseAddr(v) {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number' && Number.isFinite(v)) return BigInt(Math.trunc(v));
  const s = String(v || '').trim();
  if (!s) return null;
  try { return BigInt(s.startsWith('0x') || s.startsWith('0X') ? s : '0x' + s); } catch { return null; }
}

/**
 * Index an ordered instruction trace for instant forward/backward time-travel inspection:
 * - `stateAt(step)`: reconstructed registers + executed instruction at step index
 * - `lastWriteToRegister(reg, beforeStep)`: jump backward to the instruction that wrote `reg`
 * - `lastWriteToMemory(addr, beforeStep, size)`: jump backward to the instruction that wrote `[addr, addr+size)`
 * - `registerHistory(reg)`: full timeline of register transitions
 * - `memoryHeatmap()`: hot memory addresses & write/read frequency
 */
export class TraceTimeline {
  constructor(steps = []) {
    this.steps = Array.isArray(steps) ? steps : [];
    this.regWrites = new Map();
    this.memWrites = [];
    this.memAccessCount = new Map();
    this.eaCounts = new Map();
    this._index();
  }

  _index() {
    const prevRegs = new Map();
    for (let i = 0; i < this.steps.length; i++) {
      const st = this.steps[i] || {};
      const ea = String(st.ea || st.pc || st.rip || '');
      if (ea) this.eaCounts.set(ea, (this.eaCounts.get(ea) || 0) + 1);

      const regs = st.regs || st.registers || {};
      for (const [rawKey, rawVal] of Object.entries(regs)) {
        const key = rawKey.toLowerCase();
        const val = String(rawVal);
        if (prevRegs.get(key) !== val) {
          let list = this.regWrites.get(key);
          if (!list) { list = []; this.regWrites.set(key, list); }
          list.push({ step: i, ea, disasm: st.disasm || '', prev: prevRegs.get(key) ?? null, value: val });
          prevRegs.set(key, val);
        }
      }

      const writes = Array.isArray(st.memWrites) ? st.memWrites : (Array.isArray(st.writes) ? st.writes : []);
      for (const w of writes) {
        const addr = parseAddr(w.addr ?? w.ea);
        if (addr === null) continue;
        const size = Math.max(1, Number(w.size || 1));
        this.memWrites.push({ step: i, ea, disasm: st.disasm || '', addr, end: addr + BigInt(size), size, hex: w.hex || w.value || '' });
        const page = '0x' + (addr & ~0xfffn).toString(16);
        const cur = this.memAccessCount.get(page) || { page, reads: 0, writes: 0 };
        cur.writes++;
        this.memAccessCount.set(page, cur);
      }

      const reads = Array.isArray(st.memReads) ? st.memReads : (Array.isArray(st.reads) ? st.reads : []);
      for (const r of reads) {
        const addr = parseAddr(r.addr ?? r.ea);
        if (addr === null) continue;
        const page = '0x' + (addr & ~0xfffn).toString(16);
        const cur = this.memAccessCount.get(page) || { page, reads: 0, writes: 0 };
        cur.reads++;
        this.memAccessCount.set(page, cur);
      }
    }
  }

  stateAt(stepIdx) {
    if (!this.steps.length) return null;
    const idx = Math.max(0, Math.min(Number(stepIdx) || 0, this.steps.length - 1));
    const regs = {};
    for (const [reg, list] of this.regWrites.entries()) {
      // Binary search for latest entry with entry.step <= idx
      let lo = 0, hi = list.length - 1, ans = -1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (list[mid].step <= idx) { ans = mid; lo = mid + 1; } else hi = mid - 1;
      }
      if (ans >= 0) regs[reg] = list[ans].value;
    }
    const cur = this.steps[idx] || {};
    return {
      step: idx,
      totalSteps: this.steps.length,
      ea: cur.ea || cur.pc || cur.rip || '',
      disasm: cur.disasm || '',
      regs,
      memWrites: cur.memWrites || cur.writes || [],
      memReads: cur.memReads || cur.reads || [],
    };
  }

  lastWriteToRegister(reg, beforeStep = this.steps.length) {
    const list = this.regWrites.get(String(reg || '').toLowerCase());
    if (!list?.length) return null;
    let lo = 0, hi = list.length - 1, ans = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (list[mid].step < beforeStep) { ans = mid; lo = mid + 1; } else hi = mid - 1;
    }
    return ans >= 0 ? { reg: String(reg).toLowerCase(), ...list[ans] } : null;
  }

  lastWriteToMemory(addrInput, beforeStep = this.steps.length, size = 1) {
    const target = parseAddr(addrInput);
    if (target === null) return null;
    const targetEnd = target + BigInt(Math.max(1, Number(size) || 1));
    for (let i = this.memWrites.length - 1; i >= 0; i--) {
      const w = this.memWrites[i];
      if (w.step >= beforeStep) continue;
      if (w.addr < targetEnd && target < w.end) {
        return {
          step: w.step,
          ea: w.ea,
          disasm: w.disasm,
          addr: '0x' + w.addr.toString(16),
          size: w.size,
          hex: w.hex,
        };
      }
    }
    return null;
  }

  registerHistory(reg, limit = 128) {
    const list = this.regWrites.get(String(reg || '').toLowerCase()) || [];
    return list.slice(0, limit);
  }

  memoryHeatmap(limit = 32) {
    return [...this.memAccessCount.values()]
      .sort((a, b) => (b.writes + b.reads) - (a.writes + a.reads))
      .slice(0, limit);
  }

  summary() {
    const hotEas = [...this.eaCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 12)
      .map(([ea, hits]) => ({ ea, hits }));
    return {
      schema: 'ig5.trace-timeline.v1',
      totalSteps: this.steps.length,
      uniqueEas: this.eaCounts.size,
      trackedRegisters: [...this.regWrites.keys()],
      totalMemoryWrites: this.memWrites.length,
      hotEas,
      memoryHeatmap: this.memoryHeatmap(16),
    };
  }
}

export function buildTraceTimeline(steps) {
  return new TraceTimeline(steps);
}
