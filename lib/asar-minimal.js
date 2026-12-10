'use strict';
/**
 * Minimal pure-Node ASAR reader/writer (zero npm dependencies).
 * Used ONLY when optionally injecting the Remote SSH region-unlock bootstrap hook
 * into a cloned macOS, Windows 11, or Linux desktop app's `app.asar`.
 *
 * Preserves unpacked directory metadata (`unpacked: true`) and generates
 * `@electron/asar`-compatible per-file SHA-256 `integrity` blocks (`hash`, `blockSize`, `blocks`)
 * so Electron's `EnableEmbeddedAsarIntegrityValidation` fuse succeeds at runtime.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { withNoAsar, assertNotOfficialAntigravityApp } = require('./guards');

const DEFAULT_ASAR_BLOCK_SIZE = 4 * 1024 * 1024; // 4 MiB (@electron/asar default)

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

function computeAsarFileIntegrity(buf, blockSize = DEFAULT_ASAR_BLOCK_SIZE) {
  const effectiveBlockSize =
    Number.isSafeInteger(blockSize) && blockSize > 0 ? blockSize : DEFAULT_ASAR_BLOCK_SIZE;
  const hash = crypto.createHash('sha256').update(buf).digest('hex');
  const blocks = [];
  for (let i = 0; i < buf.length; i += effectiveBlockSize) {
    blocks.push(
      crypto
        .createHash('sha256')
        .update(buf.subarray(i, Math.min(buf.length, i + effectiveBlockSize)))
        .digest('hex')
    );
  }
  if (buf.length === 0) {
    blocks.push(hash);
  }
  return {
    algorithm: 'SHA256',
    hash,
    blockSize: effectiveBlockSize,
    blocks,
  };
}

function inspectAsarMetadata(asarPath) {
  const { header } = readAsarHeader(asarPath);
  const unpackedFiles = new Set();
  const unpackedDirs = new Set();
  let blockSize = null;

  function walk(node, prefix) {
    if (!node || !node.files) return;
    for (const name of Object.keys(node.files)) {
      const child = node.files[name];
      const rel = prefix ? `${prefix}/${name}` : name;
      if (
        blockSize === null &&
        child &&
        child.integrity &&
        Number.isSafeInteger(child.integrity.blockSize) &&
        child.integrity.blockSize > 0
      ) {
        blockSize = child.integrity.blockSize;
      }
      if (child && child.files) {
        if (child.unpacked) unpackedDirs.add(rel);
        walk(child, rel);
      } else if (child && child.unpacked) {
        unpackedFiles.add(rel);
      }
    }
  }
  walk(header, '');
  return {
    unpackedFiles,
    unpackedDirs,
    blockSize: blockSize || DEFAULT_ASAR_BLOCK_SIZE,
  };
}

function collectUnpackedFiles(asarPath) {
  return inspectAsarMetadata(asarPath).unpackedFiles;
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
    const isUnpackedDir = typeof opts.unpackDir === 'function' ? opts.unpackDir : () => false;
    const blockSize =
      Number.isSafeInteger(opts.blockSize) && opts.blockSize > 0
        ? opts.blockSize
        : DEFAULT_ASAR_BLOCK_SIZE;
    const unpackedRoot = `${destAsar}.unpacked`;
    const copyUnpacked = opts.skipUnpackedWrite !== true;
    let nextOffset = 0;
    const packedFiles = [];
    const unpackedQueue = [];

    function buildTree(dir, relPrefix, forceDirUnpacked) {
      const filesMap = {};
      let hasAnyChild = false;
      let allChildrenUnpacked = true;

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
            const linkNode = { link: relFromRoot.replace(/\\/g, '/') };
            if (forceDirUnpacked || isUnpacked(relPosix)) {
              linkNode.unpacked = true;
            } else {
              allChildrenUnpacked = false;
            }
            filesMap[entry.name] = linkNode;
            hasAnyChild = true;
            continue;
          }
          const st = fs.statSync(fullPath);
          if (st.isDirectory()) {
            const dirExplicitUnpacked = forceDirUnpacked || isUnpackedDir(relPosix) || isUnpacked(relPosix);
            const sub = buildTree(fullPath, relPosix, dirExplicitUnpacked);
            const dirNode = { files: sub.filesMap };
            if (sub.dirUnpacked) {
              dirNode.unpacked = true;
            } else {
              allChildrenUnpacked = false;
            }
            filesMap[entry.name] = dirNode;
            hasAnyChild = true;
            continue;
          }
          const buf = fs.readFileSync(fullPath);
          const integrity = computeAsarFileIntegrity(buf, blockSize);
          if (forceDirUnpacked || isUnpacked(relPosix)) {
            const node = { size: buf.length, unpacked: true, integrity };
            if ((st.mode & 0o111) !== 0 && process.platform !== 'win32') node.executable = true;
            if (copyUnpacked) unpackedQueue.push({ fullPath, relPosix, mode: st.mode });
            filesMap[entry.name] = node;
            hasAnyChild = true;
            continue;
          }
          allChildrenUnpacked = false;
          const node = { size: buf.length, offset: String(nextOffset), integrity };
          if ((st.mode & 0o111) !== 0 && process.platform !== 'win32') node.executable = true;
          packedFiles.push({ fullPath, size: buf.length });
          nextOffset += buf.length;
          filesMap[entry.name] = node;
          hasAnyChild = true;
          continue;
        }

        if (entry.isDirectory()) {
          const dirExplicitUnpacked = forceDirUnpacked || isUnpackedDir(relPosix) || isUnpacked(relPosix);
          const sub = buildTree(fullPath, relPosix, dirExplicitUnpacked);
          const dirNode = { files: sub.filesMap };
          if (sub.dirUnpacked) {
            dirNode.unpacked = true;
          } else {
            allChildrenUnpacked = false;
          }
          filesMap[entry.name] = dirNode;
          hasAnyChild = true;
          continue;
        }

        if (!entry.isFile()) continue;
        const stat = fs.statSync(fullPath);
        const executable = process.platform !== 'win32' && (stat.mode & 0o111) !== 0;
        const buf = fs.readFileSync(fullPath);
        const integrity = computeAsarFileIntegrity(buf, blockSize);

        if (forceDirUnpacked || isUnpacked(relPosix)) {
          const node = { size: buf.length, unpacked: true, integrity };
          if (executable) node.executable = true;
          filesMap[entry.name] = node;
          if (copyUnpacked) unpackedQueue.push({ fullPath, relPosix, mode: stat.mode });
          hasAnyChild = true;
          continue;
        }

        allChildrenUnpacked = false;
        const node = { size: buf.length, offset: String(nextOffset), integrity };
        if (executable) node.executable = true;
        packedFiles.push({ fullPath, size: buf.length });
        nextOffset += buf.length;
        filesMap[entry.name] = node;
        hasAnyChild = true;
      }

      const dirUnpacked = Boolean(forceDirUnpacked || (hasAnyChild && allChildrenUnpacked));
      return { filesMap, dirUnpacked };
    }

    const rootTree = buildTree(rootDir, '', false);
    const headerObj = { files: rootTree.filesMap };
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

    const destDir = path.dirname(destAsar);
    fs.mkdirSync(destDir, { recursive: true });
    const tmpAsar = `${destAsar}.tmp.${process.pid}.${Date.now()}`;
    let outFd = null;
    try {
      outFd = fs.openSync(tmpAsar, 'w');
      fs.writeSync(outFd, pre);
      fs.writeSync(outFd, headerBuf);
      if (headerPad.length > 0) fs.writeSync(outFd, headerPad);

      const copyChunk = Buffer.allocUnsafe(1024 * 1024);
      for (const item of packedFiles) {
        if (item.size === 0) continue;
        const inFd = fs.openSync(item.fullPath, 'r');
        try {
          let remaining = item.size;
          let readPos = 0;
          while (remaining > 0) {
            const toRead = Math.min(copyChunk.length, remaining);
            const n = fs.readSync(inFd, copyChunk, 0, toRead, readPos);
            if (n <= 0) {
              throw new Error(`Unexpected EOF while packing ${item.fullPath}`);
            }
            fs.writeSync(outFd, copyChunk, 0, n);
            readPos += n;
            remaining -= n;
          }
        } finally {
          fs.closeSync(inFd);
        }
      }
      fs.closeSync(outFd);
      outFd = null;
      fs.renameSync(tmpAsar, destAsar);
    } catch (err) {
      if (outFd !== null) {
        try { fs.closeSync(outFd); } catch {}
      }
      try {
        if (fs.existsSync(tmpAsar)) fs.unlinkSync(tmpAsar);
      } catch {}
      throw err;
    }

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
  DEFAULT_ASAR_BLOCK_SIZE,
  readAsarHeader,
  computeAsarHeaderSha256,
  computeAsarFileIntegrity,
  inspectAsarMetadata,
  collectUnpackedFiles,
  extractAllAsar,
  createAsarPackage,
};
