'use strict';
/**
 * Minimal pure-Node ASAR reader/writer (zero npm dependencies).
 * Used ONLY when optionally injecting the Remote SSH region-unlock bootstrap hook
 * into a cloned macOS or Windows 11 desktop app's `app.asar`.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { withNoAsar, assertNotOfficialAntigravityApp } = require('./guards');

function readAsarHeader(asarPath) {
  return withNoAsar(() => {
    const fd = fs.openSync(asarPath, 'r');
    try {
      const pre = Buffer.alloc(16);
      const n = fs.readSync(fd, pre, 0, 16, 0);
      if (n < 16 || pre.readUInt32LE(0) !== 4) {
        throw new Error(`Invalid ASAR header magic in ${asarPath}`);
      }
      const headerSizeField = pre.readUInt32LE(4);
      const strLen = pre.readUInt32LE(12);
      const headerBuf = Buffer.alloc(strLen);
      let readTotal = 0;
      while (readTotal < strLen) {
        const chunk = fs.readSync(fd, headerBuf, readTotal, strLen - readTotal, 16 + readTotal);
        if (chunk <= 0) break;
        readTotal += chunk;
      }
      if (readTotal !== strLen) {
        throw new Error(`Truncated ASAR header in ${asarPath}`);
      }
      return {
        header: JSON.parse(headerBuf.toString('utf8')),
        headerBuf,
        dataOffset: 8 + headerSizeField,
      };
    } finally {
      fs.closeSync(fd);
    }
  });
}

function computeAsarHeaderSha256(asarPath) {
  const { headerBuf } = readAsarHeader(asarPath);
  return crypto.createHash('sha256').update(headerBuf).digest('hex');
}

function collectUnpackedFiles(asarPath) {
  const { header } = readAsarHeader(asarPath);
  const unpacked = new Set();
  function walk(node, prefix) {
    if (!node || !node.files) return;
    for (const name of Object.keys(node.files)) {
      const child = node.files[name];
      const rel = prefix ? `${prefix}/${name}` : name;
      if (child && child.files) {
        walk(child, rel);
      } else if (child && child.unpacked) {
        unpacked.add(rel);
      }
    }
  }
  walk(header, '');
  return unpacked;
}

function writeAtomicBuffer(targetPath, data) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${targetPath}.tmp.${process.pid}.${Date.now()}`;
  try {
    fs.writeFileSync(tmp, data);
    fs.renameSync(tmp, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

function extractAllAsar(asarPath, destDir) {
  return withNoAsar(() => {
    const { header, dataOffset } = readAsarHeader(asarPath);
    const unpackedRoot = `${asarPath}.unpacked`;
    const deferredLinks = [];
    fs.mkdirSync(destDir, { recursive: true });
    const fd = fs.openSync(asarPath, 'r');
    try {
      function walk(node, curDest, relParts) {
        if (!node || !node.files) return;
        for (const name of Object.keys(node.files)) {
          const child = node.files[name];
          const nextDest = path.join(curDest, name);
          const nextParts = relParts.concat(name);
          if (child && child.files) {
            fs.mkdirSync(nextDest, { recursive: true });
            walk(child, nextDest, nextParts);
            continue;
          }
          if (child && child.link) {
            deferredLinks.push({ nextDest, link: child.link });
            continue;
          }
          fs.mkdirSync(path.dirname(nextDest), { recursive: true });
          if (child && child.unpacked) {
            const srcUnpacked = path.join(unpackedRoot, ...nextParts);
            if (fs.existsSync(srcUnpacked)) {
              fs.copyFileSync(srcUnpacked, nextDest);
              if (child.executable && process.platform !== 'win32') fs.chmodSync(nextDest, 0o755);
            }
            continue;
          }
          const size = Number((child && child.size) || 0);
          const offset = Number((child && child.offset) || 0);
          const buf = Buffer.alloc(size);
          if (size > 0) {
            let readTotal = 0;
            while (readTotal < size) {
              const n = fs.readSync(fd, buf, readTotal, size - readTotal, dataOffset + offset + readTotal);
              if (n <= 0) break;
              readTotal += n;
            }
          }
          fs.writeFileSync(nextDest, buf);
          if (child && child.executable && process.platform !== 'win32') fs.chmodSync(nextDest, 0o755);
        }
      }
      walk(header, destDir, []);
      for (const item of deferredLinks) {
        fs.mkdirSync(path.dirname(item.nextDest), { recursive: true });
        try {
          if (fs.existsSync(item.nextDest)) fs.unlinkSync(item.nextDest);
        } catch {}
        const linkTarget = path.join(destDir, ...String(item.link).split('/'));
        const relLink = path.relative(path.dirname(item.nextDest), linkTarget);
        try {
          fs.symlinkSync(relLink, item.nextDest);
        } catch (err) {
          if (process.platform === 'win32' && fs.existsSync(linkTarget)) {
            fs.cpSync(linkTarget, item.nextDest, { recursive: true });
          } else {
            throw err;
          }
        }
      }
    } finally {
      fs.closeSync(fd);
    }
  });
}

function createAsarPackage(srcDir, destAsar, opts = {}) {
  assertNotOfficialAntigravityApp(destAsar, 'write ASAR');
  return withNoAsar(() => {
    const rootDir = path.resolve(srcDir);
    const isUnpacked = typeof opts.unpack === 'function' ? opts.unpack : () => false;
    const unpackedRoot = `${destAsar}.unpacked`;
    const copyUnpacked = opts.skipUnpackedWrite !== true;
    let nextOffset = 0;
    const chunks = [];
    const unpackedQueue = [];

    function buildTree(dir, relPrefix) {
      const filesMap = {};
      const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
        a.name < b.name ? -1 : a.name > b.name ? 1 : 0
      );
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;

        if (entry.isSymbolicLink()) {
          const rawTarget = fs.readlinkSync(fullPath);
          const absTarget = path.resolve(dir, rawTarget);
          const relFromRoot = path.relative(rootDir, absTarget);
          if (!relFromRoot.startsWith('..') && !path.isAbsolute(relFromRoot)) {
            filesMap[entry.name] = { link: relFromRoot.replace(/\\/g, '/') };
            continue;
          }
          const st = fs.statSync(fullPath);
          if (st.isDirectory()) {
            filesMap[entry.name] = { files: buildTree(fullPath, relPosix) };
            continue;
          }
          const buf = fs.readFileSync(fullPath);
          const node = { size: buf.length, offset: String(nextOffset) };
          if ((st.mode & 0o111) !== 0) node.executable = true;
          chunks.push(buf);
          nextOffset += buf.length;
          filesMap[entry.name] = node;
          continue;
        }

        if (entry.isDirectory()) {
          filesMap[entry.name] = { files: buildTree(fullPath, relPosix) };
          continue;
        }

        if (!entry.isFile()) continue;
        const stat = fs.statSync(fullPath);
        const executable = process.platform !== 'win32' && (stat.mode & 0o111) !== 0;

        if (isUnpacked(relPosix)) {
          filesMap[entry.name] = { size: stat.size, unpacked: true };
          if (copyUnpacked) unpackedQueue.push({ fullPath, relPosix, mode: stat.mode });
          continue;
        }

        const buf = fs.readFileSync(fullPath);
        const node = { size: buf.length, offset: String(nextOffset) };
        if (executable) node.executable = true;
        chunks.push(buf);
        nextOffset += buf.length;
        filesMap[entry.name] = node;
      }
      return filesMap;
    }

    const headerObj = { files: buildTree(rootDir, '') };
    const headerBuf = Buffer.from(JSON.stringify(headerObj), 'utf8');
    const strLen = headerBuf.length;
    const alignedStrLen = (strLen + 3) & ~3;
    const padLen = alignedStrLen - strLen;
    const picklePayload = 4 + alignedStrLen;
    const headerSizeField = 4 + picklePayload;

    const pre = Buffer.alloc(16);
    pre.writeUInt32LE(4, 0);
    pre.writeUInt32LE(headerSizeField, 4);
    pre.writeUInt32LE(picklePayload, 8);
    pre.writeUInt32LE(strLen, 12);

    const headerPad = padLen > 0 ? Buffer.alloc(padLen, 0) : Buffer.alloc(0);
    const outBuf = Buffer.concat([pre, headerBuf, headerPad, ...chunks]);
    writeAtomicBuffer(destAsar, outBuf);

    if (copyUnpacked && unpackedQueue.length > 0) {
      assertNotOfficialAntigravityApp(unpackedRoot, 'write ASAR unpacked directory');
      for (const item of unpackedQueue) {
        const outFile = path.join(unpackedRoot, ...item.relPosix.split('/'));
        fs.mkdirSync(path.dirname(outFile), { recursive: true });
        fs.copyFileSync(item.fullPath, outFile);
        if (process.platform !== 'win32') {
          fs.chmodSync(outFile, item.mode & 0o777);
        }
      }
    }
    return destAsar;
  });
}

module.exports = {
  readAsarHeader,
  computeAsarHeaderSha256,
  collectUnpackedFiles,
  extractAllAsar,
  createAsarPackage,
};
