import { describe, expect, it } from 'vitest';
import { createZipArchive } from '../src/worker/zip.ts';

describe('createZipArchive (UTF-8 Store ZIP builder)', () => {
  it('writes valid PKZIP headers with UTF-8 flag for CJK filenames', () => {
    const encoder = new TextEncoder();
    const jsxBytes = encoder.encode('// 慢慢喜欢你\nvar x = 1;');
    const jsBytes = encoder.encode('console.log("bake");');

    const zip = createZipArchive([
      { name: '慢慢喜欢你_模板.jsx', data: jsxBytes },
      { name: 'spectrum_bake.js', data: jsBytes },
    ]);

    const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
    // Local File Header signature: PK\x03\x04
    expect(dv.getUint32(0, true)).toBe(0x04034b50);
    // General purpose bit flag has UTF-8 bit 11 (0x0800)
    expect(dv.getUint16(6, true) & 0x0800).toBe(0x0800);
    // End of Central Directory signature at last 22 bytes: PK\x05\x06
    const eocdOffset = zip.length - 22;
    expect(dv.getUint32(eocdOffset, true)).toBe(0x06054b50);
    // Total entries = 2
    expect(dv.getUint16(eocdOffset + 8, true)).toBe(2);
    expect(dv.getUint16(eocdOffset + 10, true)).toBe(2);
  });
});
