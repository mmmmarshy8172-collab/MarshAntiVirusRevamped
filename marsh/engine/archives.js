'use strict';
// Bounded, non-extracting ZIP reader for defensive inspection.
// It never writes archive contents to disk and rejects encrypted, ZIP64,
// multi-volume, malformed, path-traversal and oversized entries.
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const zlib = require('zlib');

const MAX_ARCHIVE_BYTES = 256 * 1024 * 1024;
const MAX_DIRECTORY_BYTES = 4 * 1024 * 1024;
const MAX_ENTRIES = 250;
const MAX_ENTRY_COMPRESSED = 4 * 1024 * 1024;
const MAX_ENTRY_UNCOMPRESSED = 8 * 1024 * 1024;
const MAX_TOTAL_UNCOMPRESSED = 32 * 1024 * 1024;

let crcTable;
function makeCrcTable() {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    table[n] = c >>> 0;
  }
  return table;
}
function crc32(buffer) {
  if (!crcTable) crcTable = makeCrcTable();
  let c = 0xffffffff;
  for (const byte of buffer) c = crcTable[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function safeEntryName(name) {
  const normalized = String(name).replace(/\\/g, '/');
  return !!normalized && !normalized.startsWith('/') && !/^[a-z]:/i.test(normalized) &&
    !normalized.split('/').some(part => part === '..' || part === '.');
}

async function readAt(handle, length, position) {
  if (!Number.isSafeInteger(length) || length < 0 || length > MAX_DIRECTORY_BYTES + 65557) throw new Error('Invalid ZIP read length.');
  const buffer = Buffer.alloc(length);
  const { bytesRead } = await handle.read(buffer, 0, length, position);
  if (bytesRead !== length) throw new Error('ZIP archive is truncated.');
  return buffer;
}


function readBufferAt(buffer, length, position) {
  if (!Number.isSafeInteger(length) || length < 0 || length > MAX_DIRECTORY_BYTES + 65557 || position < 0 || position + length > buffer.length) {
    throw new Error('ZIP read is outside the buffer bounds.');
  }
  return buffer.subarray(position, position + length);
}

async function readZipBuffer(buffer, onEntry) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 22 || buffer.length > MAX_ARCHIVE_BYTES) {
    return { inspected: 0, skipped: 1, reason: 'archive size is outside inspection limits' };
  }
  let inspected = 0, skipped = 0, expanded = 0;
  try {
    const tailLength = Math.min(buffer.length, 65557);
    const tail = readBufferAt(buffer, tailLength, buffer.length - tailLength);
    let eocd = -1;
    for (let i = tail.length - 22; i >= Math.max(0, tail.length - 65557); i--) {
      if (tail.readUInt32LE(i) === 0x06054b50) {
        const commentLength = tail.readUInt16LE(i + 20);
        if (i + 22 + commentLength === tail.length) { eocd = i; break; }
      }
    }
    if (eocd < 0) return { inspected: 0, skipped: 1, reason: 'ZIP directory footer not found' };
    const disk = tail.readUInt16LE(eocd + 4);
    const directoryDisk = tail.readUInt16LE(eocd + 6);
    const diskEntries = tail.readUInt16LE(eocd + 8);
    const entryCount = tail.readUInt16LE(eocd + 10);
    const directorySize = tail.readUInt32LE(eocd + 12);
    const directoryOffset = tail.readUInt32LE(eocd + 16);
    if (disk || directoryDisk || diskEntries !== entryCount || entryCount === 0xffff || directorySize === 0xffffffff || directoryOffset === 0xffffffff) {
      return { inspected: 0, skipped: 1, reason: 'multi-volume and ZIP64 archives are not supported' };
    }
    if (entryCount > MAX_ENTRIES || directorySize > MAX_DIRECTORY_BYTES || directoryOffset + directorySize > buffer.length || directorySize < entryCount * 46) {
      return { inspected: 0, skipped: 1, reason: 'ZIP directory exceeds inspection limits' };
    }
    const directory = readBufferAt(buffer, directorySize, directoryOffset);
    let cursor = 0;
    for (let index = 0; index < entryCount; index++) {
      if (cursor + 46 > directory.length || directory.readUInt32LE(cursor) !== 0x02014b50) { skipped++; break; }
      const flags = directory.readUInt16LE(cursor + 8);
      const method = directory.readUInt16LE(cursor + 10);
      const expectedCrc = directory.readUInt32LE(cursor + 16);
      const compressedSize = directory.readUInt32LE(cursor + 20);
      const uncompressedSize = directory.readUInt32LE(cursor + 24);
      const nameLength = directory.readUInt16LE(cursor + 28);
      const extraLength = directory.readUInt16LE(cursor + 30);
      const commentLength = directory.readUInt16LE(cursor + 32);
      const externalAttributes = directory.readUInt32LE(cursor + 38);
      const localOffset = directory.readUInt32LE(cursor + 42);
      const recordEnd = cursor + 46 + nameLength + extraLength + commentLength;
      if (recordEnd > directory.length || localOffset > buffer.length - 30) { skipped++; break; }
      const rawName = directory.subarray(cursor + 46, cursor + 46 + nameLength);
      const name = (flags & 0x0800) ? rawName.toString('utf8') : rawName.toString('latin1');
      cursor = recordEnd;
      const unixMode = (externalAttributes >>> 16) & 0xf000;
      const isDirectory = name.endsWith('/') || unixMode === 0x4000;
      const isSymlink = unixMode === 0xa000;
      if (isDirectory || isSymlink) continue;
      if (!safeEntryName(name) || (flags & 0x0001) || ![0, 8].includes(method) || compressedSize > MAX_ENTRY_COMPRESSED || uncompressedSize > MAX_ENTRY_UNCOMPRESSED || uncompressedSize > Math.max(1, compressedSize) * 100 || expanded + uncompressedSize > MAX_TOTAL_UNCOMPRESSED) { skipped++; continue; }
      try {
        const local = readBufferAt(buffer, 30, localOffset);
        if (local.readUInt32LE(0) !== 0x04034b50) { skipped++; continue; }
        const localNameLength = local.readUInt16LE(26);
        const localExtraLength = local.readUInt16LE(28);
        const dataOffset = localOffset + 30 + localNameLength + localExtraLength;
        if (dataOffset + compressedSize > directoryOffset) { skipped++; continue; }
        const compressed = readBufferAt(buffer, compressedSize, dataOffset);
        const contents = method === 0 ? Buffer.from(compressed) : zlib.inflateRawSync(compressed, { maxOutputLength: MAX_ENTRY_UNCOMPRESSED });
        if (contents.length !== uncompressedSize || crc32(contents) !== expectedCrc) { skipped++; continue; }
        expanded += contents.length;
        const keepGoing = await onEntry({ name, contents, size: contents.length });
        inspected++;
        if (keepGoing === false) { skipped++; break; }
      } catch { skipped++; }
    }
    return { inspected, skipped, reason: skipped ? 'some entries were outside safe inspection limits or could not be validated' : null };
  } catch (error) {
    return { inspected, skipped: skipped + 1, reason: error.message };
  }
}

async function readZipEntries(file, onEntry) {
  const stat = await fsp.lstat(file);
  if (!stat.isFile() || stat.isSymbolicLink()) return { inspected: 0, skipped: 0, reason: 'not a regular file' };
  if (stat.size < 22 || stat.size > MAX_ARCHIVE_BYTES) return { inspected: 0, skipped: 1, reason: 'archive size is outside inspection limits' };

  const handle = await fsp.open(file, 'r');
  let inspected = 0, skipped = 0, expanded = 0;
  try {
    const tailLength = Math.min(stat.size, 65557);
    const tail = await readAt(handle, tailLength, stat.size - tailLength);
    let eocd = -1;
    for (let i = tail.length - 22; i >= Math.max(0, tail.length - 65557); i--) {
      if (tail.readUInt32LE(i) === 0x06054b50) {
        const commentLength = tail.readUInt16LE(i + 20);
        if (i + 22 + commentLength === tail.length) { eocd = i; break; }
      }
    }
    if (eocd < 0) return { inspected: 0, skipped: 1, reason: 'ZIP directory footer not found' };
    const disk = tail.readUInt16LE(eocd + 4);
    const directoryDisk = tail.readUInt16LE(eocd + 6);
    const diskEntries = tail.readUInt16LE(eocd + 8);
    const entryCount = tail.readUInt16LE(eocd + 10);
    const directorySize = tail.readUInt32LE(eocd + 12);
    const directoryOffset = tail.readUInt32LE(eocd + 16);
    if (disk || directoryDisk || diskEntries !== entryCount || entryCount === 0xffff ||
        directorySize === 0xffffffff || directoryOffset === 0xffffffff) {
      return { inspected: 0, skipped: 1, reason: 'multi-volume and ZIP64 archives are not supported' };
    }
    if (entryCount > MAX_ENTRIES || directorySize > MAX_DIRECTORY_BYTES ||
        directoryOffset + directorySize > stat.size || directorySize < entryCount * 46) {
      return { inspected: 0, skipped: 1, reason: 'ZIP directory exceeds inspection limits' };
    }
    const directory = await readAt(handle, directorySize, directoryOffset);
    let cursor = 0;
    for (let index = 0; index < entryCount; index++) {
      if (cursor + 46 > directory.length || directory.readUInt32LE(cursor) !== 0x02014b50) {
        skipped++;
        break;
      }
      const flags = directory.readUInt16LE(cursor + 8);
      const method = directory.readUInt16LE(cursor + 10);
      const expectedCrc = directory.readUInt32LE(cursor + 16);
      const compressedSize = directory.readUInt32LE(cursor + 20);
      const uncompressedSize = directory.readUInt32LE(cursor + 24);
      const nameLength = directory.readUInt16LE(cursor + 28);
      const extraLength = directory.readUInt16LE(cursor + 30);
      const commentLength = directory.readUInt16LE(cursor + 32);
      const externalAttributes = directory.readUInt32LE(cursor + 38);
      const localOffset = directory.readUInt32LE(cursor + 42);
      const recordEnd = cursor + 46 + nameLength + extraLength + commentLength;
      if (recordEnd > directory.length || localOffset > stat.size - 30) { skipped++; break; }
      const rawName = directory.subarray(cursor + 46, cursor + 46 + nameLength);
      const name = (flags & 0x0800) ? rawName.toString('utf8') : rawName.toString('latin1');
      cursor = recordEnd;

      const unixMode = (externalAttributes >>> 16) & 0xf000;
      const isDirectory = name.endsWith('/') || unixMode === 0x4000;
      const isSymlink = unixMode === 0xa000;
      if (isDirectory || isSymlink) continue;
      if (!safeEntryName(name) || (flags & 0x0001) || ![0, 8].includes(method) ||
          compressedSize > MAX_ENTRY_COMPRESSED || uncompressedSize > MAX_ENTRY_UNCOMPRESSED ||
          uncompressedSize > Math.max(1, compressedSize) * 100 || expanded + uncompressedSize > MAX_TOTAL_UNCOMPRESSED) {
        skipped++;
        continue;
      }

      try {
        const local = await readAt(handle, 30, localOffset);
        if (local.readUInt32LE(0) !== 0x04034b50) { skipped++; continue; }
        const localNameLength = local.readUInt16LE(26);
        const localExtraLength = local.readUInt16LE(28);
        const dataOffset = localOffset + 30 + localNameLength + localExtraLength;
        if (dataOffset + compressedSize > directoryOffset) { skipped++; continue; }
        const compressed = await readAt(handle, compressedSize, dataOffset);
        let contents;
        if (method === 0) contents = compressed;
        else contents = zlib.inflateRawSync(compressed, { maxOutputLength: MAX_ENTRY_UNCOMPRESSED });
        if (contents.length !== uncompressedSize || crc32(contents) !== expectedCrc) { skipped++; continue; }
        expanded += contents.length;
        await onEntry({ name, contents, size: contents.length });
        inspected++;
      } catch {
        skipped++;
      }
    }
    return { inspected, skipped, reason: skipped ? 'some entries were outside safe inspection limits or could not be validated' : null };
  } finally {
    await handle.close();
  }
}

module.exports = {
  readZipEntries,
  readZipBuffer,
  crc32,
  safeEntryName,
  limits: Object.freeze({ MAX_ARCHIVE_BYTES, MAX_ENTRIES, MAX_ENTRY_COMPRESSED, MAX_ENTRY_UNCOMPRESSED, MAX_TOTAL_UNCOMPRESSED })
};
