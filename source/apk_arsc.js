// Pure-JS Android `resources.arsc` binary resource table parser (RES_TABLE_TYPE 0x0002).
// Extracts the global RES_STRING_POOL_TYPE (0x0001) strings and RES_TABLE_PACKAGE_TYPE (0x0200)
// package names/IDs without any external JDK or aapt dependency.

const RES_STRING_POOL_TYPE = 0x0001;
const RES_TABLE_TYPE = 0x0002;
const RES_TABLE_PACKAGE_TYPE = 0x0200;
const UTF8_FLAG = 1 << 8;

function readUtf8Length(buf, offset) {
  let b0 = buf[offset];
  if ((b0 & 0x80) === 0) return [b0, offset + 1];
  return [((b0 & 0x7f) << 8) | buf[offset + 1], offset + 2];
}

function readUtf16Length(buf, offset) {
  let u0 = buf.readUInt16LE(offset);
  if ((u0 & 0x8000) === 0) return [u0, offset + 2];
  return [((u0 & 0x7fff) << 16) | buf.readUInt16LE(offset + 2), offset + 4];
}

function decodeStringPool(buf, chunkStart, chunkSize, maxStrings = 512) {
  if (chunkSize < 28 || chunkStart + 28 > buf.length) return { count: 0, strings: [] };
  const stringCount = buf.readUInt32LE(chunkStart + 8);
  const flags = buf.readUInt32LE(chunkStart + 16);
  const stringsStart = buf.readUInt32LE(chunkStart + 20);
  const isUtf8 = (flags & UTF8_FLAG) !== 0;
  const offsetsBase = chunkStart + 28;
  const dataBase = chunkStart + stringsStart;
  const limit = Math.min(stringCount, maxStrings);
  const strings = [];

  for (let i = 0; i < limit; i++) {
    const offPos = offsetsBase + i * 4;
    if (offPos + 4 > chunkStart + chunkSize || offPos + 4 > buf.length) break;
    const rel = buf.readUInt32LE(offPos);
    let pos = dataBase + rel;
    if (pos >= buf.length || pos >= chunkStart + chunkSize) continue;
    try {
      if (isUtf8) {
        const [, p1] = readUtf8Length(buf, pos); // UTF-16 char len
        const [byteLen, p2] = readUtf8Length(buf, p1);
        if (p2 + byteLen <= buf.length) {
          strings.push(buf.toString('utf8', p2, p2 + byteLen).slice(0, 256));
        }
      } else {
        const [charLen, p1] = readUtf16Length(buf, pos);
        const byteLen = charLen * 2;
        if (p1 + byteLen <= buf.length) {
          strings.push(buf.toString('utf16le', p1, p1 + byteLen).slice(0, 256));
        }
      }
    } catch {}
  }
  return { count: stringCount, truncated: stringCount > limit, strings };
}

export function parseResourcesArsc(buffer, { maxStrings = 512 } = {}) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;
  const type = buffer.readUInt16LE(0);
  const headerSize = buffer.readUInt16LE(2);
  const totalSize = buffer.readUInt32LE(4);
  if (type !== RES_TABLE_TYPE || headerSize < 12 || totalSize > buffer.length + 64) return null;
  const packageCount = buffer.readUInt32LE(8);
  let cursor = headerSize;
  let globalPool = null;
  const packages = [];
  const limit = Math.min(buffer.length, totalSize);

  while (cursor + 8 <= limit) {
    const cType = buffer.readUInt16LE(cursor);
    const cHdr = buffer.readUInt16LE(cursor + 2);
    const cSize = buffer.readUInt32LE(cursor + 4);
    if (cSize < 8 || cursor + cSize > limit) break;
    if (cType === RES_STRING_POOL_TYPE && globalPool === null) {
      globalPool = decodeStringPool(buffer, cursor, cSize, maxStrings);
    } else if (cType === RES_TABLE_PACKAGE_TYPE && cHdr >= 284 && cursor + 268 <= limit) {
      const pkgId = buffer.readUInt32LE(cursor + 8);
      const rawName = buffer.subarray(cursor + 12, cursor + 12 + 256);
      let end = 0;
      while (end + 1 < rawName.length && (rawName[end] !== 0 || rawName[end + 1] !== 0)) end += 2;
      packages.push({ id: '0x' + pkgId.toString(16), name: rawName.subarray(0, end).toString('utf16le') });
    }
    cursor += cSize;
  }

  const allStrings = globalPool?.strings ?? [];
  const interestingStrings = [];
  for (const value of allStrings) {
    if (interestingStrings.length >= 128) break;
    let kind = null;
    if (/^(https?|wss?|ftp):\/\/[^\s"'<>]{4,}/i.test(value)) kind = 'url';
    else if (/^AIza[0-9A-Za-z_-]{20,}$/.test(value)) kind = 'google-api-key';
    else if (/firebaseio\.com|appspot\.com|amazonaws\.com/i.test(value)) kind = 'cloud-endpoint';
    else if (/^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$/.test(value)) kind = 'ip';
    if (kind) interestingStrings.push({ kind, value });
  }

  return {
    ok: true,
    schema: 'ig5.apkArsc.v1',
    packageCount,
    packages,
    stringCount: globalPool?.count ?? 0,
    stringsTruncated: globalPool?.truncated ?? false,
    strings: allStrings,
    interestingStrings,
  };
}
