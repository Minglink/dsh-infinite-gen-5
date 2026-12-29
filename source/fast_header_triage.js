// Zero-dependency <10ms binary header pre-triage (PE / ELF / Mach-O / ZIP-APK).
// Returns immediate structural metadata on ig5_open while Ghidra JVM warms up.
import fs from 'node:fs';

function shannonEntropy(buf) {
  if (!buf || buf.length === 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
  let h = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    if (!counts[i]) continue;
    const p = counts[i] / len;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 1000) / 1000;
}

export function fastHeaderTriage(filePath) {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size < 4) return null;
    const readLen = Math.min(stat.size, 65536);
    const buf = Buffer.allocUnsafe(readLen);
    const fd = fs.openSync(filePath, 'r');
    let n = 0;
    try { n = fs.readSync(fd, buf, 0, readLen, 0); } finally { fs.closeSync(fd); }
    const slice = n < readLen ? buf.subarray(0, n) : buf;
    const headEntropy = shannonEntropy(slice);
    const out = { sizeBytes: stat.size, headEntropy, format: 'unknown', bits: null, arch: null };

    // PE (MZ)
    if (n >= 64 && slice[0] === 0x4d && slice[1] === 0x5a) {
      const peOff = slice.readUInt32LE(0x3c);
      if (peOff > 0 && peOff + 24 <= n && slice.readUInt32LE(peOff) === 0x00004550) {
        const machine = slice.readUInt16LE(peOff + 4);
        const numSections = slice.readUInt16LE(peOff + 6);
        const optSize = slice.readUInt16LE(peOff + 20);
        const optOff = peOff + 24;
        const magic = optOff + 2 <= n ? slice.readUInt16LE(optOff) : 0;
        out.format = 'PE';
        out.bits = magic === 0x20b ? 64 : magic === 0x10b ? 32 : null;
        out.arch = machine === 0x8664 ? 'x86_64' : machine === 0x014c ? 'x86' : machine === 0xaa64 ? 'aarch64' : `0x${machine.toString(16)}`;
        out.sectionCount = numSections;
        if (optOff + 20 <= n) out.entryRva = `0x${slice.readUInt32LE(optOff + 16).toString(16)}`;
        const secOff = optOff + optSize;
        const rwxSections = [];
        for (let i = 0; i < Math.min(numSections, 32) && secOff + (i + 1) * 40 <= n; i++) {
          const base = secOff + i * 40;
          const name = slice.subarray(base, base + 8).toString('ascii').replace(/\0+$/, '');
          const chars = slice.readUInt32LE(base + 36);
          if (((chars & 0xe0000000) >>> 0) === 0xe0000000) rwxSections.push(name || `sec_${i}`);
        }
        if (rwxSections.length) out.rwxSections = rwxSections;
        if (headEntropy >= 7.1 || rwxSections.length > 0) out.packedHint = true;
        return out;
      }
    }

    // ELF
    if (n >= 52 && slice[0] === 0x7f && slice[1] === 0x45 && slice[2] === 0x4c && slice[3] === 0x46) {
      const cls = slice[4];
      const le = slice[5] === 1;
      const machine = le ? slice.readUInt16LE(18) : slice.readUInt16BE(18);
      out.format = 'ELF';
      out.bits = cls === 2 ? 64 : cls === 1 ? 32 : null;
      out.endian = le ? 'little' : 'big';
      out.arch = machine === 62 ? 'x86_64' : machine === 3 ? 'x86' : machine === 183 ? 'aarch64' : machine === 40 ? 'arm' : `0x${machine.toString(16)}`;
      if (headEntropy >= 7.2) out.packedHint = true;
      return out;
    }

    // Mach-O / Universal
    const m32 = slice.readUInt32BE(0);
    if ([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca].includes(m32)) {
      out.format = (m32 === 0xcafebabe || m32 === 0xbebafeca) ? 'Mach-O-Fat' : 'Mach-O';
      out.bits = (m32 === 0xfeedfacf || m32 === 0xcffaedfe) ? 64 : 32;
      return out;
    }

    // ZIP / APK / JAR
    if (slice[0] === 0x50 && slice[1] === 0x4b && (slice[2] === 0x03 || slice[2] === 0x05)) {
      out.format = filePath.toLowerCase().endsWith('.apk') ? 'APK' : 'ZIP';
      return out;
    }

    return out;
  } catch {
    return null;
  }
}
