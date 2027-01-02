import { describe, expect, it } from 'vitest';
import { createZipArchive } from '../src/worker/zip.ts';

describe('createZipArchive (UTF-8 Store ZIP builder)', () => {
  it('writes valid PKZIP headers, DOS minimum date 0x0021, CRC32, and central directory integrity for CJK filenames', () => {
    const encoder = new TextEncoder();
    const jsxBytes = encoder.encode('// 慢慢喜欢你\nvar x = 1;');
    const checkBytes = encoder.encode('123456789'); // IEEE CRC-32 test vector = 0xcbf43926

    const zip = createZipArchive([
      { name: '慢慢喜欢你_模板.jsx', data: jsxBytes },
      { name: 'sub/check.txt', data: checkBytes },
    ]);

    const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
    const decoder = new TextDecoder();

    // End of Central Directory signature at last 22 bytes: PK\x05\x06
    const eocdOffset = zip.length - 22;
    expect(dv.getUint32(eocdOffset, true)).toBe(0x06054b50);
    expect(dv.getUint16(eocdOffset + 8, true)).toBe(2);
    expect(dv.getUint16(eocdOffset + 10, true)).toBe(2);

    const centralSize = dv.getUint32(eocdOffset + 12, true);
    const centralOffset = dv.getUint32(eocdOffset + 16, true);
    expect(centralOffset + centralSize).toBe(eocdOffset);

    // Walk central directory & verify every matching local file header + payload
    let cdPos = centralOffset;
    const extracted: Array<{ name: string; crc: number; content: Uint8Array }> = [];
    for (let i = 0; i < 2; i++) {
      expect(dv.getUint32(cdPos, true)).toBe(0x02014b50);
      expect(dv.getUint16(cdPos + 8, true) & 0x0800).toBe(0x0800); // UTF-8 flag
      expect(dv.getUint16(cdPos + 14, true)).toBe(0x0021); // DOS min date 1980-01-01
      const cdCrc = dv.getUint32(cdPos + 16, true);
      const cdCompSize = dv.getUint32(cdPos + 20, true);
      const cdUncompSize = dv.getUint32(cdPos + 24, true);
      const cdNameLen = dv.getUint16(cdPos + 28, true);
      const localOffset = dv.getUint32(cdPos + 42, true);
      const cdName = decoder.decode(zip.subarray(cdPos + 46, cdPos + 46 + cdNameLen));

      // Verify corresponding Local File Header
      expect(dv.getUint32(localOffset, true)).toBe(0x04034b50);
      expect(dv.getUint16(localOffset + 6, true) & 0x0800).toBe(0x0800);
      expect(dv.getUint16(localOffset + 12, true)).toBe(0x0021); // DOS min date 1980-01-01
      const lfCrc = dv.getUint32(localOffset + 14, true);
      const lfCompSize = dv.getUint32(localOffset + 18, true);
      const lfUncompSize = dv.getUint32(localOffset + 22, true);
      const lfNameLen = dv.getUint16(localOffset + 26, true);
      const lfName = decoder.decode(zip.subarray(localOffset + 30, localOffset + 30 + lfNameLen));

      expect(lfName).toBe(cdName);
      expect(lfCrc).toBe(cdCrc);
      expect(lfCompSize).toBe(cdCompSize);
      expect(lfUncompSize).toBe(cdUncompSize);

      const dataStart = localOffset + 30 + lfNameLen;
      extracted.push({
        name: cdName,
        crc: cdCrc,
        content: zip.subarray(dataStart, dataStart + lfUncompSize),
      });
      cdPos += 46 + cdNameLen;
    }

    expect(cdPos).toBe(eocdOffset);
    expect(extracted[0].name).toBe('慢慢喜欢你_模板.jsx');
    expect(extracted[0].content).toEqual(jsxBytes);
    expect(extracted[1].name).toBe('sub/check.txt');
    expect(extracted[1].crc).toBe(0xcbf43926);
    expect(extracted[1].content).toEqual(checkBytes);
  });

  it('allows case-distinct legacy entries while rejecting exact duplicates, unsafe paths, and oversized names', () => {
    const data = new Uint8Array([1, 2, 3]);
    // Legacy bundles with case-distinct filenames remain downloadable on ZIP cache miss
    const caseDistinctZip = createZipArchive([
      { name: 'Script.jsx', data: new Uint8Array([1]) },
      { name: 'script.jsx', data: new Uint8Array([2]) },
    ]);
    const dv = new DataView(
      caseDistinctZip.buffer,
      caseDistinctZip.byteOffset,
      caseDistinctZip.byteLength,
    );
    expect(dv.getUint16(caseDistinctZip.length - 22 + 8, true)).toBe(2);

    expect(() => createZipArchive([{ name: '', data }])).toThrow();
    expect(() => createZipArchive([{ name: '../evil.jsx', data }])).toThrow();
    expect(() => createZipArchive([{ name: 'dir/../evil.jsx', data }])).toThrow();
    expect(() => createZipArchive([{ name: '/etc/passwd', data }])).toThrow();
    expect(() => createZipArchive([{ name: 'dir\\evil.jsx', data }])).toThrow();
    expect(() => createZipArchive([{ name: 'evil\0.jsx', data }])).toThrow();
    expect(() =>
      createZipArchive([
        { name: 'Script.jsx', data },
        { name: 'Script.jsx', data },
      ]),
    ).toThrow();
    expect(() => createZipArchive([{ name: 'a'.repeat(0x10000), data }])).toThrow();
  });
});
