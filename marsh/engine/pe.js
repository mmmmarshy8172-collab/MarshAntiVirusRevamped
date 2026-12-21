'use strict';
// Conservative Portable Executable metadata parser. Reads only the bounded
// prefix already held by the scanner; it never loads or executes the image.
function entropy(buffer) {
  if (!buffer || !buffer.length) return 0;
  const counts = new Uint32Array(256);
  for (const value of buffer) counts[value]++;
  let result = 0;
  for (const count of counts) if (count) { const p = count / buffer.length; result -= p * Math.log2(p); }
  return result;
}
function parse(buffer, fileSize = buffer?.length || 0) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 64 || buffer[0] !== 0x4d || buffer[1] !== 0x5a) return { isPE: false, valid: false, reason: 'No DOS executable header' };
  const peOffset = buffer.readUInt32LE(0x3c);
  if (peOffset < 64 || peOffset > 1024 * 1024 || peOffset + 24 > buffer.length) {
    return { isPE: true, valid: false, incomplete: peOffset + 24 > buffer.length && fileSize > buffer.length, reason: 'PE header is outside the inspected prefix or malformed' };
  }
  if (buffer.toString('ascii', peOffset, peOffset + 4) !== 'PE\0\0') return { isPE: true, valid: false, reason: 'PE signature is invalid' };
  const coff = peOffset + 4;
  const machine = buffer.readUInt16LE(coff);
  const sectionCount = buffer.readUInt16LE(coff + 2);
  const optionalSize = buffer.readUInt16LE(coff + 16);
  const characteristics = buffer.readUInt16LE(coff + 18);
  if (!sectionCount || sectionCount > 96 || optionalSize < 64) return { isPE: true, valid: false, reason: 'PE COFF metadata is outside safe parser limits' };
  const optional = coff + 20;
  if (optional + optionalSize > buffer.length) return { isPE: true, valid: false, incomplete: fileSize > buffer.length, reason: 'Optional PE header is incomplete' };
  const magic = buffer.readUInt16LE(optional);
  if (![0x10b, 0x20b].includes(magic)) return { isPE: true, valid: false, reason: 'Optional PE header has an unsupported magic value' };
  const entryPoint = buffer.readUInt32LE(optional + 16);
  const dllCharacteristicsOffset = magic === 0x20b ? 70 : 70;
  const dllCharacteristics = optionalSize >= dllCharacteristicsOffset + 2 ? buffer.readUInt16LE(optional + dllCharacteristicsOffset) : 0;
  const sectionTable = optional + optionalSize;
  if (sectionTable + sectionCount * 40 > buffer.length) return { isPE: true, valid: false, incomplete: fileSize > buffer.length, reason: 'PE section table is incomplete' };
  const sections = [];
  for (let i = 0; i < sectionCount; i++) {
    const at = sectionTable + i * 40;
    const name = buffer.subarray(at, at + 8).toString('ascii').replace(/\0.*$/, '');
    const virtualSize = buffer.readUInt32LE(at + 8);
    const virtualAddress = buffer.readUInt32LE(at + 12);
    const rawSize = buffer.readUInt32LE(at + 16);
    const rawPointer = buffer.readUInt32LE(at + 20);
    const flags = buffer.readUInt32LE(at + 36);
    let sampleEntropy = null;
    if (rawSize && rawPointer < buffer.length) {
      const end = Math.min(buffer.length, rawPointer + rawSize, rawPointer + 1024 * 1024);
      if (end > rawPointer) sampleEntropy = Number(entropy(buffer.subarray(rawPointer, end)).toFixed(3));
    }
    sections.push({ name, virtualSize, virtualAddress, rawSize, rawPointer, executable: !!(flags & 0x20000000), writable: !!(flags & 0x80000000), readable: !!(flags & 0x40000000), entropy: sampleEntropy });
  }
  return {
    isPE: true, valid: true, machine, sectionCount, characteristics,
    architecture: machine === 0x8664 ? 'x64' : machine === 0x14c ? 'x86' : machine === 0xaa64 ? 'ARM64' : 'other',
    entryPoint, aslr: !!(dllCharacteristics & 0x0040), dep: !!(dllCharacteristics & 0x0100), cfg: !!(dllCharacteristics & 0x4000),
    sections
  };
}
module.exports = { parse, entropy };
