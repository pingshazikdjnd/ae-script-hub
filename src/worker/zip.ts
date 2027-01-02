/**
 * Zero-dependency Store-mode ZIP archive builder for Cloudflare Workers.
 * Sets UTF-8 flag (bit 11) so CJK filenames extract cleanly on Windows & macOS.
 */

export interface ZipEntryInput {
  name: string;
  data: Uint8Array;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

const MAX_UINT16 = 0xffff;
const MAX_UINT32 = 0xffffffff;
// Valid DOS minimum date: 1980-01-01 ((0 << 9) | (1 << 5) | 1)
const DOS_MIN_DATE = 0x0021;

function validateZipEntryName(name: string): void {
  if (!name) {
    throw new Error('ZIP entry name must not be empty');
  }
  if (name.includes('\0')) {
    throw new Error('ZIP entry name must not contain NUL bytes');
  }
  if (name.includes('\\')) {
    throw new Error('ZIP entry name must not contain backslashes');
  }
  if (name.startsWith('/')) {
    throw new Error('ZIP entry name must not start with "/"');
  }
  const segments = name.split('/');
  if (segments.some((seg) => seg === '..')) {
    throw new Error('ZIP entry name must not contain ".." path traversal segments');
  }
}

export function createZipArchive(entries: ZipEntryInput[]): Uint8Array {
  if (entries.length > MAX_UINT16) {
    throw new Error(`ZIP archive entry count (${entries.length}) exceeds 16-bit limit (${MAX_UINT16})`);
  }

  const encoder = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  const seenNames = new Set<string>();
  let offset = 0;

  for (const entry of entries) {
    validateZipEntryName(entry.name);
    const lowerName = entry.name.toLowerCase();
    if (seenNames.has(lowerName)) {
      throw new Error(`Duplicate ZIP entry name (case-insensitive): ${entry.name}`);
    }
    seenNames.add(lowerName);

    const nameBytes = encoder.encode(entry.name);
    if (nameBytes.length > MAX_UINT16) {
      throw new Error(`ZIP entry name exceeds 16-bit UTF-8 byte limit (${MAX_UINT16}): ${entry.name}`);
    }
    const data = entry.data;
    if (data.length > MAX_UINT32) {
      throw new Error(`ZIP entry data exceeds 32-bit size limit (${MAX_UINT32}): ${entry.name}`);
    }
    if (offset > MAX_UINT32) {
      throw new Error(`ZIP local header offset exceeds 32-bit limit (${MAX_UINT32})`);
    }
    const crc = crc32(data);

    // Local file header (30 bytes + filename)
    const localHeader = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true); // signature
    lv.setUint16(4, 20, true); // version needed
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    lv.setUint16(8, 0, true); // compression: store
    lv.setUint16(10, 0, true); // mod time (00:00:00)
    lv.setUint16(12, DOS_MIN_DATE, true); // mod date (1980-01-01)
    lv.setUint32(14, crc, true);
    lv.setUint32(18, data.length, true);
    lv.setUint32(22, data.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true); // extra length
    localHeader.set(nameBytes, 30);

    localParts.push(localHeader, data);

    // Central directory header (46 bytes + filename)
    const centralHeader = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(centralHeader.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true); // version made by
    cv.setUint16(6, 20, true); // version needed
    cv.setUint16(8, 0x0800, true); // UTF-8 flag
    cv.setUint16(10, 0, true); // store
    cv.setUint16(12, 0, true); // mod time (00:00:00)
    cv.setUint16(14, DOS_MIN_DATE, true); // mod date (1980-01-01)
    cv.setUint32(16, crc, true);
    cv.setUint32(20, data.length, true);
    cv.setUint32(24, data.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    centralHeader.set(nameBytes, 46);

    centralParts.push(centralHeader);
    offset += localHeader.length + data.length;
  }

  const centralSize = centralParts.reduce((acc, p) => acc + p.length, 0);
  if (offset > MAX_UINT32) {
    throw new Error(`ZIP central directory offset exceeds 32-bit limit (${MAX_UINT32})`);
  }
  if (centralSize > MAX_UINT32) {
    throw new Error(`ZIP central directory size exceeds 32-bit limit (${MAX_UINT32})`);
  }
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const totalSize = offset + centralSize + eocd.length;
  const out = new Uint8Array(totalSize);
  let pos = 0;
  for (const part of localParts) {
    out.set(part, pos);
    pos += part.length;
  }
  for (const part of centralParts) {
    out.set(part, pos);
    pos += part.length;
  }
  out.set(eocd, pos);
  return out;
}
