// ImHex Pattern Language (.hexpat)-inspired declarative binary struct evaluator.
// Layer: analysis (pure JS, zero external deps).

export const HEXPAT_PRESETS = Object.freeze({
  pe_dos_nt: `struct DOSHeader {
  char e_magic[2];
  u16 e_cblp;
  u16 e_cp;
  u16 e_crlc;
  u16 e_cparhdr;
  u16 e_minalloc;
  u16 e_maxalloc;
  u16 e_ss;
  u16 e_sp;
  u16 e_csum;
  u16 e_ip;
  u16 e_cs;
  u16 e_lfarlc;
  u16 e_ovno;
  u8 e_res[8];
  u16 e_oemid;
  u16 e_oeminfo;
  u8 e_res2[20];
  u32 e_lfanew;
};
DOSHeader dos @ 0x0;`,
  elf64_hdr: `struct Elf64Header {
  u8 e_ident_magic[4];
  u8 ei_class;
  u8 ei_data;
  u8 ei_version;
  u8 ei_osabi;
  u8 ei_pad[8];
  u16 e_type;
  u16 e_machine;
  u32 e_version;
  u64 e_entry;
  u64 e_phoff;
  u64 e_shoff;
  u32 e_flags;
  u16 e_ehsize;
  u16 e_phentsize;
  u16 e_phnum;
  u16 e_shentsize;
  u16 e_shnum;
  u16 e_shstrndx;
};
Elf64Header elf @ 0x0;`,
  macho64_hdr: `struct MachO64Header {
  u32 magic;
  u32 cputype;
  u32 cpusubtype;
  u32 filetype;
  u32 ncmds;
  u32 sizeofcmds;
  u32 flags;
  u32 reserved;
};
MachO64Header macho @ 0x0;`,
  zip_local: `struct ZipLocalHeader {
  char sig[4];
  u16 version;
  u16 flags;
  u16 method;
  u16 mod_time;
  u16 mod_date;
  u32 crc32;
  u32 comp_size;
  u32 uncomp_size;
  u16 name_len;
  u16 extra_len;
};
ZipLocalHeader zip @ 0x0;`,
  png_hdr: `struct PngHeader {
  u8 magic[8];
  be u32 ihdr_len;
  char ihdr_type[4];
  be u32 width;
  be u32 height;
  u8 bit_depth;
  u8 color_type;
};
PngHeader png @ 0x0;`,
});

const PALETTE = ['#38bdf8', '#a78bfa', '#34d399', '#fbbf24', '#fb7185', '#f97316', '#22d3ee', '#c084fc'];
const PRIM_SIZES = { u8: 1, i8: 1, char: 1, u16: 2, i16: 2, u32: 4, i32: 4, u64: 8, i64: 8 };

function readPrim(buf, off, type, endian) {
  const le = endian !== 'be';
  if (off < 0 || off + PRIM_SIZES[type] > buf.length) return null;
  switch (type) {
    case 'u8': return buf.readUInt8(off);
    case 'i8': return buf.readInt8(off);
    case 'char': return String.fromCharCode(buf.readUInt8(off));
    case 'u16': return le ? buf.readUInt16LE(off) : buf.readUInt16BE(off);
    case 'i16': return le ? buf.readInt16LE(off) : buf.readInt16BE(off);
    case 'u32': return le ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
    case 'i32': return le ? buf.readInt32LE(off) : buf.readInt32BE(off);
    case 'u64': return (le ? buf.readBigUInt64LE(off) : buf.readBigUInt64BE(off)).toString();
    case 'i64': return (le ? buf.readBigInt64LE(off) : buf.readBigInt64BE(off)).toString();
    default: return null;
  }
}

function stripComments(src) {
  return String(src || '').replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
}

/**
 * Parse a `.hexpat`-style struct DSL and decode fields from `bufferOrHex`.
 */
export function evaluateHexpat(patternSource, bufferOrHex, { baseOffset = 0, preset = null, defaultEndian = 'le' } = {}) {
  const src = preset && HEXPAT_PRESETS[preset] ? HEXPAT_PRESETS[preset] : String(patternSource || '');
  const buf = Buffer.isBuffer(bufferOrHex)
    ? bufferOrHex
    : Buffer.from(String(bufferOrHex || '').replace(/[^0-9a-fA-F]/g, ''), 'hex');
  const clean = stripComments(src);

  const structs = new Map();
  const structRe = /struct\s+([A-Za-z_]\w*)\s*\{([^}]*)\}\s*;/g;
  let m;
  while ((m = structRe.exec(clean)) !== null) {
    const body = m[2];
    const members = [];
    for (const rawLine of body.split(';')) {
      const line = rawLine.trim();
      if (!line) continue;
      const fm = /^(?:(le|be)\s+)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)(?:\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\])?$/.exec(line);
      if (!fm) continue;
      members.push({
        endian: fm[1] || null,
        type: fm[2],
        name: fm[3],
        count: fm[4] ? Number(fm[4]) : null,
      });
    }
    structs.set(m[1], members);
  }

  const withoutStructs = clean.replace(structRe, '');
  const placements = [];
  const placeRe = /(?:(le|be)\s+)?([A-Za-z_]\w*)\s+([A-Za-z_]\w*)(?:\s*\[\s*(0x[0-9a-fA-F]+|\d+)\s*\])?\s*@\s*(0x[0-9a-fA-F]+|\d+)\s*;/g;
  while ((m = placeRe.exec(withoutStructs)) !== null) {
    placements.push({
      endian: m[1] || defaultEndian,
      type: m[2],
      name: m[3],
      count: m[4] ? Number(m[4]) : null,
      offset: Number(m[5]),
    });
  }
  // If user defined a single struct without an explicit `@ 0x0;` placement, place it at 0 automatically.
  if (!placements.length && structs.size > 0) {
    const firstName = [...structs.keys()][0];
    placements.push({ endian: defaultEndian, type: firstName, name: firstName.toLowerCase(), count: null, offset: 0 });
  }

  const fields = [];
  let colorIdx = 0;

  function decodeType(type, namePrefix, offset, endian, count, depth = 0) {
    if (depth > 8 || offset < 0 || offset >= buf.length || fields.length >= 256) return offset;
    if (PRIM_SIZES[type]) {
      const unit = PRIM_SIZES[type];
      if (count !== null) {
        const total = Math.min(unit * count, Math.max(0, buf.length - offset));
        const slice = buf.subarray(offset, offset + total);
        let display;
        if (type === 'char') {
          display = slice.toString('latin1').replace(/\x00+$/, '');
        } else if (type === 'u8') {
          display = slice.toString('hex');
        } else {
          const vals = [];
          for (let i = 0; i < count && offset + (i + 1) * unit <= buf.length; i++) {
            vals.push(readPrim(buf, offset + i * unit, type, endian));
          }
          display = vals;
        }
        fields.push({
          name: namePrefix,
          type: `${type}[${count}]`,
          endian,
          offset: baseOffset + offset,
          offsetHex: '0x' + (baseOffset + offset).toString(16),
          size: total,
          value: display,
          hex: slice.subarray(0, 32).toString('hex'),
          color: PALETTE[colorIdx++ % PALETTE.length],
        });
        return offset + unit * count;
      }
      if (offset + unit > buf.length) return buf.length;
      const val = readPrim(buf, offset, type, endian);
      const raw = buf.subarray(offset, offset + unit).toString('hex');
      fields.push({
        name: namePrefix,
        type,
        endian,
        offset: baseOffset + offset,
        offsetHex: '0x' + (baseOffset + offset).toString(16),
        size: unit,
        value: val,
        valueHex: typeof val === 'number' ? '0x' + (val >>> 0).toString(16) : (typeof val === 'string' && /^\d+$/.test(val) ? '0x' + BigInt(val).toString(16) : undefined),
        hex: raw,
        color: PALETTE[colorIdx++ % PALETTE.length],
      });
      return offset + unit;
    }
    const members = structs.get(type);
    if (!members) return offset;
    const loops = count !== null ? Math.min(count, 64) : 1;
    let cur = offset;
    for (let idx = 0; idx < loops; idx++) {
      const pfx = count !== null ? `${namePrefix}[${idx}]` : namePrefix;
      for (const mem of members) {
        cur = decodeType(mem.type, `${pfx}.${mem.name}`, cur, mem.endian || endian, mem.count, depth + 1);
      }
    }
    return cur;
  }

  for (const p of placements) {
    decodeType(p.type, p.name, p.offset, p.endian || defaultEndian, p.count, 0);
  }

  return {
    ok: true,
    schema: 'ig5.hexpat.v1',
    preset: preset || null,
    byteLength: buf.length,
    structNames: [...structs.keys()],
    fieldCount: fields.length,
    fields,
  };
}
