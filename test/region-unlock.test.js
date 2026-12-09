'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const guards = require('../lib/guards');
const machoUnlock = require('../lib/macho-unlock');
const elfUnlock = require('../lib/elf-unlock');
const peUnlock = require('../lib/pe-unlock');
const desktopUnlock = require('../lib/desktop-unlock');
const cliUnlock = require('../lib/cli-unlock');
const vscodeUnlock = require('../lib/vscode-unlock');
const asarMinimal = require('../lib/asar-minimal');
const sshAsarUnlock = require('../lib/ssh-asar-unlock');

function encodeArm64BCond(cond, fromOff, toOff) {
  const imm19 = (toOff - fromOff) / 4;
  return (0x54000000 | ((imm19 & 0x7ffff) << 5) | (cond & 0x0f)) >>> 0;
}

function writeSyntheticGopclntab(buf, pclnBase, textVA, functions, sentinelEndOff = 0x900, minLC = 0x04) {
  const fnOff = 0x100;
  const pclnOff = 0x400;
  Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]).copy(buf, pclnBase);
  buf.writeBigUInt64LE(BigInt(functions.length), pclnBase + 8);
  buf.writeBigUInt64LE(textVA, pclnBase + 24);
  buf.writeBigUInt64LE(BigInt(fnOff), pclnBase + 32);
  buf.writeBigUInt64LE(BigInt(pclnOff), pclnBase + 64);

  const fnstart = pclnBase + fnOff;
  const pcln = pclnBase + pclnOff;
  const recBaseRelToPcln = (functions.length + 1) * 8 + 16;

  let nameCursor = 0;
  for (let i = 0; i < functions.length; i++) {
    const fn = functions[i];
    const nameBytes = Buffer.from(`${fn.name}\0`, 'ascii');
    nameBytes.copy(buf, fnstart + nameCursor);

    const funcoff = recBaseRelToPcln + i * 8;
    buf.writeUInt32LE(fn.entryoff, pcln + i * 8);
    buf.writeUInt32LE(funcoff, pcln + i * 8 + 4);
    buf.writeUInt32LE(fn.entryoff, pcln + funcoff);
    buf.writeInt32LE(nameCursor, pcln + funcoff + 4);

    nameCursor += nameBytes.length;
  }
  buf.writeUInt32LE(sentinelEndOff, pcln + functions.length * 8);
}

function populateArm64CheckFreeTierBody(buf, fnStart) {
  buf.writeUInt32LE(0xd28e4cc6, fnStart + 0x04);

  const T1 = fnStart + 0x20;
  const p1 = T1 + 0x0c;
  const tailEnd1 = p1 + 0x14;
  buf.writeUInt32LE(encodeArm64BCond(0x0d, T1, tailEnd1 + 0x10), T1);
  buf.writeUInt32LE(0xf100251f, p1);
  buf.writeUInt32LE(encodeArm64BCond(0x01, p1 + 4, T1), p1 + 4);
  buf.writeUInt32LE(encodeArm64BCond(0x01, p1 + 8, T1), p1 + 8);
  buf.writeUInt32LE(0x7101c8ff, p1 + 0x0c);
  buf.writeUInt32LE(encodeArm64BCond(0x01, p1 + 0x10, T1), p1 + 0x10);
  buf.writeUInt32LE(0xaa1f03e0, tailEnd1);
  buf.writeUInt32LE(0xf85f83fd, tailEnd1 + 4);
  buf.writeUInt32LE(0xf84b07fe, tailEnd1 + 8);
  buf.writeUInt32LE(0xd65f03c0, tailEnd1 + 12);

  const T2 = fnStart + 0xc0;
  const p2 = T2 + 0x0c;
  const tailEnd2 = p2 + 0x14;
  buf.writeUInt32LE(encodeArm64BCond(0x0d, T2, tailEnd2 + 0x2c), T2);
  buf.writeUInt32LE(0xf100249f, p2);
  buf.writeUInt32LE(encodeArm64BCond(0x01, p2 + 4, T2), p2 + 4);
  buf.writeUInt32LE(encodeArm64BCond(0x01, p2 + 8, T2), p2 + 8);
  buf.writeUInt32LE(0x7101c87f, p2 + 0x0c);
  buf.writeUInt32LE(encodeArm64BCond(0x01, p2 + 0x10, T2), p2 + 0x10);
  buf.writeUInt32LE(0xb400006b, tailEnd2);

  return { allowedBranch: p1 + 4, regionBranch: p2 + 4 };
}

function populateX64CheckFreeTierBody(buf, chkStart) {
  const alwTop = chkStart + 0x20;
  const alwCmp = chkStart + 0x38;
  const alwRet = alwCmp + 28;
  const alwExit = alwRet + 4;
  buf[alwTop] = 0x48; buf[alwTop + 1] = 0xff; buf[alwTop + 2] = 0xc7;
  buf[alwTop + 3] = 0x7e; buf.writeInt8(alwExit - (alwTop + 5), alwTop + 4);
  Buffer.from('4983f809', 'hex').copy(buf, alwCmp);
  buf[alwCmp + 4] = 0x75; buf.writeInt8(alwTop - (alwCmp + 6), alwCmp + 5);
  Buffer.from('49b8667265652d746965', 'hex').copy(buf, alwCmp + 6);
  Buffer.from('4180790872', 'hex').copy(buf, alwCmp + 16);
  buf[alwCmp + 21] = 0x75; buf.writeInt8(alwTop - (alwCmp + 23), alwCmp + 22);
  buf[alwCmp + 23] = 0xeb; buf.writeInt8(alwRet - (alwCmp + 25), alwCmp + 24);
  Buffer.from('31c0c9c3', 'hex').copy(buf, alwRet);

  const inelTop = chkStart + 0xa0;
  const inelExit = chkStart + 0x1a0;
  buf[inelTop] = 0x48; buf[inelTop + 1] = 0xff; buf[inelTop + 2] = 0xc0;
  buf[inelTop + 3] = 0x0f; buf[inelTop + 4] = 0x8e; buf.writeInt32LE(inelExit - (inelTop + 9), inelTop + 5);
  const inelCmp = chkStart + 0x120;
  const inelBranchOff = inelCmp + 4;
  Buffer.from('4883ff09', 'hex').copy(buf, inelCmp);
  buf[inelBranchOff] = 0x0f; buf[inelBranchOff + 1] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 6), inelBranchOff + 2);
  Buffer.from('48bf667265652d746965', 'hex').copy(buf, inelBranchOff + 6);
  Buffer.from('48393e', 'hex').copy(buf, inelBranchOff + 16);
  buf[inelBranchOff + 19] = 0x0f; buf[inelBranchOff + 20] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 25), inelBranchOff + 21);
  Buffer.from('807e0872', 'hex').copy(buf, inelBranchOff + 25);
  buf[inelBranchOff + 29] = 0x0f; buf[inelBranchOff + 30] = 0x85;
  buf.writeInt32LE(inelTop - (inelBranchOff + 35), inelBranchOff + 31);
  buf[inelBranchOff + 35] = 0x48; buf[inelBranchOff + 36] = 0x85; buf[inelBranchOff + 37] = 0xd2;

  return { alwCmp, inelBranchOff };
}

function buildMachOArm64Fixture() {
  const buf = Buffer.alloc(0x5000, 0);
  const textOff = 0x1000;
  const textVA = 0x100000000n;

  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x0100000c, 4);
  buf.writeUInt32LE(2, 12);
  buf.writeUInt32LE(2, 16);
  buf.writeUInt32LE(24 + 152, 20);

  buf.writeUInt32LE(0x1b, 32);
  buf.writeUInt32LE(24, 36);
  Buffer.from('aabbccddeeff00112233445566778899', 'hex').copy(buf, 40);

  buf.writeUInt32LE(0x19, 56);
  buf.writeUInt32LE(152, 60);
  buf.write('__TEXT\0', 64, 'ascii');
  buf.writeUInt32LE(1, 56 + 64);

  const sectOff = 56 + 72;
  buf.write('__text\0', sectOff, 'ascii');
  buf.write('__TEXT\0', sectOff + 16, 'ascii');
  buf.writeBigUInt64LE(textVA, sectOff + 32);
  buf.writeBigUInt64LE(0x2000n, sectOff + 40);
  buf.writeUInt32LE(textOff, sectOff + 48);

  writeSyntheticGopclntab(
    buf,
    0x3000,
    textVA,
    [
      { entryoff: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
      { entryoff: 0x100, name: 'pkg/authclient.ValidateAndOnboardAccount' },
      { entryoff: 0x400, name: 'pkg/authclient.checkFreeTierEligibility' },
      { entryoff: 0x800, name: 'pkg/authclient.afterFn' },
    ],
    0x900
  );

  const valStart = textOff + 0x100;
  buf.writeUInt32LE(0x940000c0, valStart);
  buf.writeUInt32LE(0xd65f03c0, valStart + 4);

  const { allowedBranch, regionBranch } = populateArm64CheckFreeTierBody(buf, textOff + 0x400);
  return { buf, allowedBranch, regionBranch };
}

function writeElfSectionHeader(buf, offset, { nameOff, type, flags, addr, fileOff, size, entsize = 0 }) {
  buf.writeUInt32LE(nameOff, offset + 0);
  buf.writeUInt32LE(type, offset + 4);
  buf.writeBigUInt64LE(BigInt(flags), offset + 8);
  buf.writeBigUInt64LE(BigInt(addr), offset + 16);
  buf.writeBigUInt64LE(BigInt(fileOff), offset + 24);
  buf.writeBigUInt64LE(BigInt(size), offset + 32);
  buf.writeUInt32LE(0, offset + 40);
  buf.writeUInt32LE(0, offset + 44);
  buf.writeBigUInt64LE(8n, offset + 48);
  buf.writeBigUInt64LE(BigInt(entsize), offset + 56);
}

function buildElf64X64PieFixture() {
  const buf = Buffer.alloc(0x8000, 0);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0);
  buf.writeUInt16LE(3, 16);
  buf.writeUInt16LE(62, 18);
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x7000n, 40);
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(5, 60);
  buf.writeUInt16LE(4, 62);

  const textOff = 0x1000;
  const textVA = 0x1000;
  const goTextOff = 0x1080;
  const goTextVA = 0x1080;

  const valEntry = 0x100;
  Buffer.from('e8000200004885c0c9c3', 'hex').copy(buf, goTextOff + valEntry);

  const chkEntry = 0x300;
  const { alwCmp, inelBranchOff } = populateX64CheckFreeTierBody(buf, goTextOff + chkEntry);

  const pclnOff = 0x3800;
  const pclnVA = 0x3800;
  writeSyntheticGopclntab(
    buf,
    pclnOff,
    0n,
    [
      { entryoff: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
      { entryoff: valEntry, name: 'pkg/authclient.ValidateAndOnboardAccount' },
      { entryoff: chkEntry, name: 'pkg/authclient.checkFreeTierEligibility' },
    ],
    0x980,
    0x01
  );

  const relaOff = 0x5000;
  const moddataVA = 0x9000;
  buf.writeBigUInt64LE(BigInt(moddataVA), relaOff + 0);
  buf.writeBigUInt64LE(8n, relaOff + 8);
  buf.writeBigInt64LE(BigInt(pclnVA), relaOff + 16);
  buf.writeBigUInt64LE(BigInt(moddataVA + 0xa0), relaOff + 24);
  buf.writeBigUInt64LE(8n, relaOff + 32);
  buf.writeBigInt64LE(BigInt(goTextVA), relaOff + 40);

  const shstrOff = 0x6000;
  const shstr = '\0.text\0.lrodata\0.rela.dyn\0.shstrtab\0';
  buf.write(shstr, shstrOff, 'ascii');

  writeElfSectionHeader(buf, 0x7000 + 0 * 64, { nameOff: 0, type: 0, flags: 0, addr: 0, fileOff: 0, size: 0 });
  writeElfSectionHeader(buf, 0x7000 + 1 * 64, { nameOff: 1, type: 1, flags: 6, addr: textVA, fileOff: textOff, size: 0x1800 });
  writeElfSectionHeader(buf, 0x7000 + 2 * 64, { nameOff: 7, type: 1, flags: 2, addr: pclnVA, fileOff: pclnOff, size: 0x1000 });
  writeElfSectionHeader(buf, 0x7000 + 3 * 64, { nameOff: 16, type: 4, flags: 2, addr: relaOff, fileOff: relaOff, size: 48, entsize: 24 });
  writeElfSectionHeader(buf, 0x7000 + 4 * 64, { nameOff: 26, type: 3, flags: 0, addr: 0, fileOff: shstrOff, size: shstr.length });

  return { buf, alwCmp, inelBranchOff };
}

function writePeSectionHeader(buf, offset, { name, vsize, vaddr, rawsize, rawptr, chars }) {
  buf.write(name, offset, 8, 'ascii');
  buf.writeUInt32LE(vsize, offset + 8);
  buf.writeUInt32LE(vaddr, offset + 12);
  buf.writeUInt32LE(rawsize, offset + 16);
  buf.writeUInt32LE(rawptr, offset + 20);
  buf.writeUInt32LE(chars, offset + 36);
}

/**
 * Build a synthetic Windows 11 PE32+ fixture (`x86-64` or `arm64`) matching Go 1.26+
 * cgo PIE layout: `pcHeader.textStart == 0`, non-zero CRT stub offset before `runtime.text`,
 * `runtime.firstmoduledata` in `.data`, optional `ElectronAsar` integrity JSON in `.rdata`,
 * and an Authenticode `WIN_CERTIFICATE` trailer with valid PE CheckSum.
 */
function buildPe64Fixture({ arch = 'x86-64', embedAsarHash = null } = {}) {
  const certOffset = 0x5000;
  const certSize = 0x200;
  const buf = Buffer.alloc(certOffset + certSize, 0);

  const peOff = 0x80;
  const optOff = peOff + 24;
  const optSize = 240; // standard PE32+ optional header size
  const sectOff = optOff + optSize;
  const imageBase = 0x140000000n;

  buf.writeUInt16LE(0x5a4d, 0); // MZ
  buf.writeUInt32LE(peOff, 0x3c);
  buf.writeUInt32LE(0x00004550, peOff); // PE\0\0
  buf.writeUInt16LE(arch === 'arm64' ? 0xaa64 : 0x8664, peOff + 4);
  buf.writeUInt16LE(3, peOff + 6); // .text, .rdata, .data
  buf.writeUInt16LE(optSize, peOff + 20);
  buf.writeUInt16LE(0x0022, peOff + 22);

  buf.writeUInt16LE(0x020b, optOff); // PE32+
  buf.writeBigUInt64LE(imageBase, optOff + 24);
  buf.writeUInt16LE(3, optOff + 68); // SUBSYSTEM_WINDOWS_CUI
  buf.writeUInt16LE(0x8160, optOff + 70); // DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT
  buf.writeUInt32LE(16, optOff + 108); // NumberOfRvaAndSizes

  // DataDirectory[4] = IMAGE_DIRECTORY_ENTRY_SECURITY (raw file offset + size)
  buf.writeUInt32LE(certOffset, optOff + 112 + 4 * 8);
  buf.writeUInt32LE(certSize, optOff + 112 + 4 * 8 + 4);
  buf.fill(0xab, certOffset, certOffset + certSize);

  const textOff = 0x400;
  const textRva = 0x1000;
  const textSize = 0x1c00;

  const rdataOff = 0x2000;
  const rdataRva = 0x3000;
  const rdataSize = 0x2000;

  const dataOff = 0x4000;
  const dataRva = 0x5000;
  const dataSize = 0x1000;

  writePeSectionHeader(buf, sectOff + 0 * 40, {
    name: '.text',
    vsize: textSize,
    vaddr: textRva,
    rawsize: textSize,
    rawptr: textOff,
    chars: 0x60000020,
  });
  writePeSectionHeader(buf, sectOff + 1 * 40, {
    name: '.rdata',
    vsize: rdataSize,
    vaddr: rdataRva,
    rawsize: rdataSize,
    rawptr: rdataOff,
    chars: 0x40000040,
  });
  writePeSectionHeader(buf, sectOff + 2 * 40, {
    name: '.data',
    vsize: dataSize,
    vaddr: dataRva,
    rawsize: dataSize,
    rawptr: dataOff,
    chars: 0xc0000040,
  });

  // Place Go runtime.text at +0x180 inside .text (simulating preceding C/CRT startup stubs)
  const crtStubSize = 0x180;
  const goTextOff = textOff + crtStubSize;
  const goTextVA = imageBase + BigInt(textRva + crtStubSize);

  const valEntry = 0x100;
  const chkEntry = 0x300;
  let branchMeta;
  if (arch === 'arm64') {
    buf.writeUInt32LE(0x94000080, goTextOff + valEntry);
    buf.writeUInt32LE(0xd65f03c0, goTextOff + valEntry + 4);
    const armRes = populateArm64CheckFreeTierBody(buf, goTextOff + chkEntry);
    branchMeta = { allowedOffset: armRes.allowedBranch, inelBranchOff: armRes.regionBranch };
  } else {
    Buffer.from('e8000200004885c0c9c3', 'hex').copy(buf, goTextOff + valEntry);
    const x64Res = populateX64CheckFreeTierBody(buf, goTextOff + chkEntry);
    branchMeta = { allowedOffset: x64Res.alwCmp + 4, inelBranchOff: x64Res.inelBranchOff };
  }

  // Write .gopclntab inside .rdata with textStart == 0 (Go 1.26+ Windows PIE style)
  const pclnOff = rdataOff + 0x100;
  const pclnVA = imageBase + BigInt(rdataRva + 0x100);
  writeSyntheticGopclntab(
    buf,
    pclnOff,
    0n,
    [
      { entryoff: 0x000, name: 'internal/abi.(*RegArgs).Dump' },
      { entryoff: valEntry, name: 'pkg/authclient.ValidateAndOnboardAccount' },
      { entryoff: chkEntry, name: 'pkg/authclient.checkFreeTierEligibility' },
      { entryoff: 0x700, name: 'pkg/authclient.afterFn' },
    ],
    0x800,
    arch === 'arm64' ? 0x04 : 0x01
  );

  if (embedAsarHash) {
    const jsonPayload = JSON.stringify([
      { file: 'resources\\app.asar', alg: 'SHA256', value: embedAsarHash },
    ]);
    buf.write(jsonPayload, rdataOff + 0xc00, 'utf8');
  }

  // Populate runtime.firstmoduledata in .data (+0x00 pcHeader, +0x80 ftab, +0xa0 minpc/maxpc, +0xb0 text/etext)
  const modOff = dataOff + 0x80;
  buf.writeBigUInt64LE(pclnVA, modOff + 0x00);
  buf.writeBigUInt64LE(pclnVA + 0x400n, modOff + 0x80);
  buf.writeBigUInt64LE(5n, modOff + 0x88);
  buf.writeBigUInt64LE(goTextVA, modOff + 0xa0);
  buf.writeBigUInt64LE(goTextVA + 0x800n, modOff + 0xa8);
  buf.writeBigUInt64LE(goTextVA, modOff + 0xb0);
  buf.writeBigUInt64LE(goTextVA + 0x800n, modOff + 0xb8);

  const checksum = peUnlock.computePeChecksum(buf, optOff + 64);
  buf.writeUInt32LE(checksum, optOff + 64);

  return {
    buf,
    checksumOffset: optOff + 64,
    certOffset,
    ...branchMeta,
  };
}

test('zero-coupling audit: zero external dependencies and zero references to unrelated Hakimi modules', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);

  const forbiddenRefs = [
    'AntigravityContextMeter',
    'meter-renderer',
    'meter-main',
    'meter-collector',
    'meter-account',
    'meter-quota',
    'hakimi-updater',
    'hakimi-network',
    'hakimi-icon',
    'i18n-runtime',
    'zh-CN.json',
  ];

  function scanDir(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== 'test' && entry.name !== '.git') scanDir(full);
      } else if (/\.(js|py|sh|ps1|cmd|json)$/.test(entry.name)) {
        const text = fs.readFileSync(full, 'utf8');
        for (const token of forbiddenRefs) {
          assert.equal(
            text.includes(token),
            false,
            `Unexpected coupled reference "${token}" in ${path.relative(ROOT, full)}`
          );
        }
      }
    }
  }
  scanDir(ROOT);
});

test('macOS Desktop Mach-O ARM64 unlock supports .app directory resolution and guards official Antigravity.app', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-desktop-test-'));
  try {
    const fx = buildMachOArm64Fixture();
    const appDir = path.join(tmp, 'Antigravity-Unlocked.app');
    const lsPath = path.join(appDir, 'Contents', 'Resources', 'bin', 'language_server');
    fs.mkdirSync(path.dirname(lsPath), { recursive: true });
    fs.writeFileSync(lsPath, fx.buf, { mode: 0o755 });

    const origAllowed = fx.buf.readUInt32LE(fx.allowedBranch);
    const pre = machoUnlock.analyzeRegionUnlock(appDir);
    assert.equal(pre.ok, true);
    assert.equal(pre.status, 'unpatched');

    const applied = machoUnlock.applyRegionUnlock(appDir);
    assert.equal(applied.ok, true);
    assert.equal(applied.status, 'patched');

    const disk = fs.readFileSync(lsPath);
    assert.equal(disk.readUInt32LE(fx.allowedBranch), origAllowed);
    assert.equal((disk.readUInt32LE(fx.regionBranch) & 0xfc000000) >>> 0, 0x14000000);

    assert.throws(
      () => machoUnlock.applyRegionUnlock('/Applications/Antigravity.app'),
      /Refusing to apply region unlock official Antigravity\.app/
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Windows 11 Desktop PE32+ (x86-64 & ARM64) unlock resolves cloned app dir, strips stale Authenticode, updates PE CheckSum, and guards official Windows installs', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-win11-desktop-'));
  try {
    // 1. Guard verification on official vs cloned Windows 11 paths
    assert.equal(
      guards.isOfficialAntigravityPath('C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\resources\\bin\\language_server.exe'),
      true
    );
    assert.equal(
      guards.isOfficialAntigravityPath('C:\\Program Files\\Antigravity\\Antigravity.exe'),
      true
    );
    assert.equal(
      guards.isOfficialAntigravityPath('C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity-Unlocked\\resources\\bin\\language_server.exe'),
      false
    );
    assert.equal(
      guards.isOfficialAntigravityPath('C:\\Users\\Alice\\AppData\\Local\\agy\\bin\\agy.exe'),
      false
    );

    const officialSimDir = path.join(tmp, 'AppData', 'Local', 'Programs', 'Antigravity');
    fs.mkdirSync(path.join(officialSimDir, 'resources', 'bin'), { recursive: true });
    assert.throws(
      () => desktopUnlock.applyDesktopRegionUnlock(officialSimDir),
      /Refusing to apply region unlock official Windows Antigravity installation/
    );

    // 2. Cloned Windows 11 Desktop directory (PE32+ x86-64 with firstmoduledata & Authenticode trailer)
    const fxX64 = buildPe64Fixture({ arch: 'x86-64' });
    const clonedWinDir = path.join(tmp, 'AppData', 'Local', 'Programs', 'Antigravity-Unlocked');
    const winLsPath = path.join(clonedWinDir, 'resources', 'bin', 'language_server.exe');
    fs.mkdirSync(path.dirname(winLsPath), { recursive: true });
    fs.writeFileSync(winLsPath, fxX64.buf);

    const pre = desktopUnlock.analyzeDesktopRegionUnlock(clonedWinDir);
    assert.equal(pre.ok, true, pre.error);
    assert.equal(pre.format, 'PE');
    assert.equal(pre.arch, 'x86-64');
    assert.equal(pre.goTextSource, 'pe_firstmoduledata');
    assert.equal(pre.status, 'unpatched');
    assert.equal(pre.hasAuthenticode, true);

    const applied = desktopUnlock.applyDesktopRegionUnlock(clonedWinDir);
    assert.equal(applied.ok, true, applied.error);
    assert.equal(applied.modified, true);

    const patchedDisk = fs.readFileSync(winLsPath);
    assert.equal(patchedDisk.length, fxX64.certOffset); // trailing invalidated cert table stripped cleanly
    assert.equal(
      patchedDisk.readUInt32LE(fxX64.checksumOffset),
      peUnlock.computePeChecksum(patchedDisk, fxX64.checksumOffset)
    );
    assert.equal(patchedDisk[fxX64.allowedOffset], 0x75); // allowedTiers untouched
    assert.equal(patchedDisk[fxX64.inelBranchOff], 0x90);
    assert.equal(patchedDisk[fxX64.inelBranchOff + 1], 0xe9);

    // 3. Windows 11 ARM64 PE32+ verification
    const fxArm64 = buildPe64Fixture({ arch: 'arm64' });
    const arm64Exe = path.join(tmp, 'language_server_arm64.exe');
    fs.writeFileSync(arm64Exe, fxArm64.buf);
    const armRes = peUnlock.patchPeBinaryFile(arm64Exe);
    assert.equal(armRes.ok, true, armRes.error);
    assert.equal(armRes.arch, 'arm64');
    assert.equal(armRes.modified, true);
    const afterArm = peUnlock.analyzePeRegionUnlock(arm64Exe);
    assert.equal(afterArm.status, 'patched');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Windows 11 agy.exe CLI (%LOCALAPPDATA%\\agy\\bin\\agy.exe) and VSCode extension (%USERPROFILE%\\.gemini\\bin\\agy.exe) unlock & Python byte-for-byte parity', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-win11-cli-vs-'));
  try {
    const homeDir = path.join(tmp, 'UserHome');
    const localAppData = path.join(homeDir, 'AppData', 'Local');
    const stateDir = path.join(localAppData, 'antigravity-region-unlock');
    const fxX64 = buildPe64Fixture({ arch: 'x86-64' });
    const fxArm64 = buildPe64Fixture({ arch: 'arm64' });

    // 1. Windows 11 agy.exe CLI auto-detection & Node apply
    const winCliBin = path.join(localAppData, 'agy', 'bin', 'agy.exe');
    fs.mkdirSync(path.dirname(winCliBin), { recursive: true });
    fs.writeFileSync(winCliBin, fxX64.buf);

    const cliRes = cliUnlock.applyAgyCliUnlock({
      platform: 'win32',
      homeDir,
      localAppData,
      stateDir,
    });
    assert.equal(cliRes.ok, true, cliRes.error);
    assert.equal(cliRes.format, 'PE');
    assert.equal(cliRes.arch, 'x86-64');
    assert.equal(cliRes.changed, true);
    assert.equal(cliRes.analysis.status, 'patched');
    const nodePatchedBytes = fs.readFileSync(winCliBin);

    // 2. Windows 11 VSCode extension backend (~/.gemini/bin/agy.exe) on win32
    const winVsBin = vscodeUnlock.getVSCodeAgyBinaryPath({ homeDir, platform: 'win32' });
    assert.ok(winVsBin.endsWith(path.join('.gemini', 'bin', 'agy.exe')));
    fs.mkdirSync(path.dirname(winVsBin), { recursive: true });
    fs.writeFileSync(winVsBin, fxArm64.buf);

    const vsRes = vscodeUnlock.runVSCodeAntigravityRegionUnlock({
      action: 'apply',
      platform: 'win32',
      homeDir,
      stateDir,
    });
    assert.equal(vsRes.ok, true, vsRes.error);
    assert.equal(vsRes.format, 'PE');
    assert.equal(vsRes.arch, 'arm64');
    assert.equal(vsRes.changed, true);
    assert.equal(vsRes.analysis.status, 'patched');
    assert.ok(cliRes.backupPath.includes(path.join('backups', 'cli-unlock')));
    assert.ok(vsRes.backupPath.includes(path.join('backups', 'vscode-unlock')));

    // 3. Python agy-patch.py & windows-unlock.py byte-for-byte parity with Node PE32+ patcher
    const pyTargetA = path.join(tmp, 'py_agy_a.exe');
    const pyTargetB = path.join(tmp, 'py_agy_b.exe');
    fs.writeFileSync(pyTargetA, fxX64.buf);
    fs.writeFileSync(pyTargetB, fxX64.buf);

    const rAgyPy = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'agy-patch.py'), '--binary', pyTargetA, '--in-place'],
      { encoding: 'utf8' }
    );
    assert.equal(rAgyPy.status, 0, rAgyPy.stderr + rAgyPy.stdout);
    assert.equal(Buffer.compare(fs.readFileSync(pyTargetA), nodePatchedBytes), 0);

    const rWinPy = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'windows-unlock.py'), 'patch', '--binary', pyTargetB, '--json'],
      {
        encoding: 'utf8',
        env: { ...process.env, HOME: homeDir, LOCALAPPDATA: localAppData, AG_REGION_WINDOWS_STATE_DIR: stateDir },
      }
    );
    assert.equal(rWinPy.status, 0, rWinPy.stderr + rWinPy.stdout);
    assert.equal(Buffer.compare(fs.readFileSync(pyTargetB), nodePatchedBytes), 0);

    // 4. Python windows-unlock.py restore + build-desktop pure-Python clone builder
    const rWinRestore = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'windows-unlock.py'), 'restore', '--binary', pyTargetB, '--json'],
      {
        encoding: 'utf8',
        env: { ...process.env, HOME: homeDir, LOCALAPPDATA: localAppData, AG_REGION_WINDOWS_STATE_DIR: stateDir },
      }
    );
    assert.equal(rWinRestore.status, 0, rWinRestore.stderr + rWinRestore.stdout);
    assert.equal(Buffer.compare(fs.readFileSync(pyTargetB), fxX64.buf), 0);

    const fakeOfficialWin = path.join(localAppData, 'Programs', 'Antigravity');
    const fakeClonedWin = path.join(localAppData, 'Programs', 'Antigravity-Unlocked');
    fs.mkdirSync(path.join(fakeOfficialWin, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(fakeOfficialWin, 'resources', 'bin', 'language_server.exe'), fxX64.buf);

    const rBuildDesk = spawnSync(
      'python3',
      [
        path.join(ROOT, 'python', 'windows-unlock.py'),
        'build-desktop',
        '--from',
        fakeOfficialWin,
        '--app',
        fakeClonedWin,
        '--json',
      ],
      {
        encoding: 'utf8',
        env: { ...process.env, HOME: homeDir, LOCALAPPDATA: localAppData },
      }
    );
    assert.equal(rBuildDesk.status, 0, rBuildDesk.stderr + rBuildDesk.stdout);
    // Official source remains untouched, cloned language_server.exe matches Node patched bytes
    assert.equal(
      Buffer.compare(fs.readFileSync(path.join(fakeOfficialWin, 'resources', 'bin', 'language_server.exe')), fxX64.buf),
      0
    );
    assert.equal(
      Buffer.compare(
        fs.readFileSync(path.join(fakeClonedWin, 'resources', 'bin', 'language_server.exe')),
        nodePatchedBytes
      ),
      0
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('agy CLI and VSCode extension unlock work across Homebrew wrappers, Mach-O, and Linux ELF64 PIE', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-cli-vscode-test-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    const fxElf = buildElf64X64PieFixture();
    const fxMacho = buildMachOArm64Fixture();

    // 1. Homebrew Cask wrapper resolution for agy CLI
    const versionDir = path.join(tmp, 'Caskroom', 'antigravity-cli', '1.5.25');
    const wrapper = path.join(versionDir, '.homebrew-command-wrappers', 'agy');
    const brewBin = path.join(versionDir, 'antigravity');
    const brewLink = path.join(tmp, 'bin', 'agy');
    fs.mkdirSync(path.dirname(wrapper), { recursive: true });
    fs.mkdirSync(path.dirname(brewLink), { recursive: true });
    fs.writeFileSync(brewBin, fxMacho.buf, { mode: 0o755 });
    fs.writeFileSync(wrapper, `#!/bin/bash\nexec "${brewBin}" "$@"\n`, { mode: 0o755 });
    fs.symlinkSync(wrapper, brewLink);

    const cliRes = cliUnlock.applyAgyCliUnlock({
      searchPaths: [brewLink],
      homeDir,
      stateDir,
      skipCodesign: true,
    });
    assert.equal(cliRes.ok, true, cliRes.error);
    assert.equal(cliRes.changed, true);
    assert.equal(cliRes.analysis.status, 'patched');

    // 2. VSCode extension dedicated ~/.gemini/bin/agy ELF64 PIE backend
    const vscodeBin = vscodeUnlock.getVSCodeAgyBinaryPath({ homeDir, platform: 'linux' });
    fs.mkdirSync(path.dirname(vscodeBin), { recursive: true });
    fs.writeFileSync(vscodeBin, fxElf.buf, { mode: 0o755 });

    const vsRes = vscodeUnlock.runVSCodeAntigravityRegionUnlock({
      action: 'apply',
      homeDir,
      platform: 'linux',
      stateDir,
      skipCodesign: true,
    });
    assert.equal(vsRes.ok, true, vsRes.error);
    assert.equal(vsRes.changed, true);
    assert.equal(vsRes.analysis.status, 'patched');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Python tools (agy-patch.py & linux-unlock.py) and unified unlock.js CLI match Node engine byte-for-byte including WSL2 .antigravity-server', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-py-parity-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    const fxElf = buildElf64X64PieFixture();

    const agyBin = path.join(homeDir, '.local', 'bin', 'agy');
    const vsBin = path.join(homeDir, '.gemini', 'bin', 'agy');
    const hubBin = path.join(homeDir, '.antigravity-hub-server', 'bin', '2.36.0-linux-x64', 'language_server');
    const wslBin = path.join(homeDir, '.antigravity-server', 'bin', '2.39.0', 'language_server');
    for (const p of [agyBin, vsBin, hubBin, wslBin]) {
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, fxElf.buf, { mode: 0o755 });
    }

    const rPyVs = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'agy-patch.py'), '--vscode', '--in-place'],
      { encoding: 'utf8', env: { ...process.env, HOME: homeDir } }
    );
    assert.equal(rPyVs.status, 0, rPyVs.stderr + rPyVs.stdout);

    const rLinux = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'linux-unlock.py'), 'patch', '--json'],
      {
        encoding: 'utf8',
        env: { ...process.env, HOME: homeDir, AG_REGION_LINUX_STATE_DIR: stateDir, AGY_CLI_BIN: '' },
      }
    );
    assert.equal(rLinux.status, 0, rLinux.stderr + rLinux.stdout);
    const parsedLinux = JSON.parse(rLinux.stdout);
    assert.equal(parsedLinux.ok, true);

    const rUnified = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'status', '--json'],
      { encoding: 'utf8', env: { ...process.env, HOME: homeDir } }
    );
    assert.equal(rUnified.status, 0, rUnified.stderr);
    const statusReport = JSON.parse(rUnified.stdout);
    assert.equal(statusReport.cli.status, 'patched');
    assert.equal(statusReport.vscode.status, 'patched');
    assert.equal(statusReport.linuxHubServers.length, 2);
    assert.equal(statusReport.linuxHubServers[0].status, 'patched');
    assert.equal(statusReport.linuxHubServers[1].status, 'patched');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('optional Remote SSH ASAR bootstrap injector only modifies bootstrapScript.js, syncs Windows Antigravity.exe ElectronAsar hash, and produces valid POSIX sh', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-ssh-asar-'));
  try {
    const srcDir = path.join(tmp, 'src');
    fs.mkdirSync(path.join(srcDir, 'dist', 'remote'), { recursive: true });
    fs.writeFileSync(
      path.join(srcDir, 'dist', 'remote', 'bootstrapScript.js'),
      `'use strict';\nfunction build(header, SCRIPT_BODY) {\n  return header + SCRIPT_BODY;\n}\nmodule.exports = { build };\n`,
      'utf8'
    );
    fs.writeFileSync(path.join(srcDir, 'dist', 'preload.js'), `'use strict';\n// untouched preload\n`, 'utf8');

    const srcAsar = path.join(tmp, 'src.asar');
    const clonedWinDir = path.join(tmp, 'Antigravity-Unlocked');
    const destAsar = path.join(clonedWinDir, 'resources', 'app.asar');
    const clonedExe = path.join(clonedWinDir, 'Antigravity.exe');
    asarMinimal.createAsarPackage(srcDir, srcAsar);

    const origAsarSha = asarMinimal.computeAsarHeaderSha256(srcAsar);
    const fxExe = buildPe64Fixture({ arch: 'x86-64', embedAsarHash: origAsarSha });
    fs.mkdirSync(clonedWinDir, { recursive: true });
    fs.writeFileSync(clonedExe, fxExe.buf);

    const injected = sshAsarUnlock.injectRemoteSshRegionIntoAsar({
      srcAsar,
      destAsar,
      exePath: clonedExe,
    });
    assert.equal(injected.ok, true);
    assert.equal(injected.headerSha256.length, 64);
    assert.notEqual(injected.headerSha256, origAsarSha);
    assert.equal(injected.exeIntegritySync.updated, true);

    const updatedExeBuf = fs.readFileSync(clonedExe);
    assert.ok(updatedExeBuf.includes(Buffer.from(injected.headerSha256, 'ascii')));
    assert.equal(
      updatedExeBuf.readUInt32LE(fxExe.checksumOffset),
      peUnlock.computePeChecksum(updatedExeBuf, fxExe.checksumOffset)
    );

    const unpackCheck = path.join(tmp, 'unpacked');
    asarMinimal.extractAllAsar(destAsar, unpackCheck);
    assert.equal(
      fs.readFileSync(path.join(unpackCheck, 'dist', 'preload.js'), 'utf8'),
      `'use strict';\n// untouched preload\n`
    );

    const mod = require(path.join(unpackCheck, 'dist', 'remote', 'bootstrapScript.js'));
    const generatedSh = mod.build('#!/bin/sh\nset -u\n', '\nagy_main; exit $?\n');
    assert.ok(generatedSh.includes('ag_reg_patch_bin()'));

    const shSyntax = spawnSync('sh', ['-n'], { input: generatedSh, encoding: 'utf8' });
    assert.equal(shSyntax.status, 0, shSyntax.stderr);

    const macScriptSyntax = spawnSync('bash', ['-n', path.join(ROOT, 'macos', 'build-unlocked-app.sh')], {
      encoding: 'utf8',
    });
    assert.equal(macScriptSyntax.status, 0, macScriptSyntax.stderr);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('regression audit: Windows PowerShell 5.1 BOM/CRLF safety, CLI flag validation, PE32 rejection, and read-only/directory restore handling', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-audit-reg-'));
  try {
    // 1. PowerShell 5.1 encoding & parser safety (UTF-8 BOM, CRLF, zero here-strings, zero smart quotes)
    for (const psName of ['build-unlocked-app.ps1', 'unlock-all.ps1']) {
      const psPath = path.join(ROOT, 'windows', psName);
      const raw = fs.readFileSync(psPath);
      assert.equal(raw[0], 0xef, `${psName} missing UTF-8 BOM[0]`);
      assert.equal(raw[1], 0xbb, `${psName} missing UTF-8 BOM[1]`);
      assert.equal(raw[2], 0xbf, `${psName} missing UTF-8 BOM[2]`);
      const text = raw.subarray(3).toString('utf8');
      assert.equal(text.includes('@"'), false, `${psName} should not contain @" here-string`);
      assert.equal(text.includes('"@'), false, `${psName} should not contain "@ here-string`);
      assert.equal(/[\u2018\u2019\u201c\u201d]/.test(text), false, `${psName} contains smart quotes`);
      const hasCrlf = text.includes('\r\n');
      const strippedCrlf = text.replace(/\r\n/g, '');
      assert.equal(strippedCrlf.includes('\r'), false, `${psName} contains bare CR`);
      if (hasCrlf) {
        assert.equal(strippedCrlf.includes('\n'), false, `${psName} mixes CRLF and bare LF`);
      }
    }

    // 2. windows-unlock.cmd pure ASCII + CRLF + actual Python execution probe
    const cmdRaw = fs.readFileSync(path.join(ROOT, 'python', 'windows-unlock.cmd'));
    for (let i = 0; i < cmdRaw.length; i++) {
      assert.ok(cmdRaw[i] < 0x80, `windows-unlock.cmd contains non-ASCII byte at offset ${i}`);
    }
    const cmdText = cmdRaw.toString('ascii');
    assert.ok(cmdText.includes('sys.version_info[0] >= 3'));
    const cmdHasCrlf = cmdText.includes('\r\n');
    const cmdStripped = cmdText.replace(/\r\n/g, '');
    assert.equal(cmdStripped.includes('\r'), false);
    if (cmdHasCrlf) {
      assert.equal(cmdStripped.includes('\n'), false);
    }
    const gitAttr = fs.readFileSync(path.join(ROOT, '.gitattributes'), 'utf8');
    assert.ok(gitAttr.includes('*.ps1 text eol=crlf'));
    assert.ok(gitAttr.includes('*.cmd text eol=crlf'));
    assert.ok(gitAttr.includes('*.sh text eol=lf'));

    // 3. CLI missing-value & unknown-flag validation (exit code 2)
    for (const badArgs of [
      ['status', '--bad-flag'],
      ['desktop', '--analyze', '--bad-flag'],
      ['pe', '--analyze'],
      ['pe', '--bad-flag'],
      ['elf', '--apply'],
      ['ssh-asar', '--src-asar'],
      ['ssh-asar', '--src-asar', 'a.asar', '--exe'],
      ['ssh-asar', '--src-asar', '--json'],
    ]) {
      const r = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), ...badArgs], { encoding: 'utf8' });
      assert.equal(r.status, 2, `Expected exit 2 for args ${JSON.stringify(badArgs)}, got ${r.status}`);
    }
    assert.throws(() => sshAsarUnlock.injectRemoteSshRegionIntoAsar({}), /源 ASAR/);

    // 4. 32-bit PE32 (magic 0x10b) binary is cleanly rejected by both Node and Python
    const pe32Buf = Buffer.alloc(0x200, 0);
    pe32Buf.writeUInt16LE(0x5a4d, 0);
    pe32Buf.writeUInt32LE(0x80, 0x3c);
    pe32Buf.writeUInt32LE(0x00004550, 0x80);
    pe32Buf.writeUInt16LE(0x014c, 0x80 + 4); // IMAGE_FILE_MACHINE_I386
    pe32Buf.writeUInt16LE(0x00e0, 0x80 + 20);
    pe32Buf.writeUInt16LE(0x010b, 0x80 + 24); // PE32 (32-bit)
    const pe32Path = path.join(tmp, 'dummy32.exe');
    fs.writeFileSync(pe32Path, pe32Buf);

    const det32 = cliUnlock.detectAgyCliBinary({ searchPaths: [pe32Path], platform: 'win32' });
    assert.equal(det32.found, false);

    const pyCheck32 = spawnSync(
      'python3',
      [
        '-c',
        'import importlib.util, sys; s=importlib.util.spec_from_file_location("m", sys.argv[1]); m=importlib.util.module_from_spec(s); s.loader.exec_module(m); assert not m.is_supported_executable(sys.argv[2])',
        path.join(ROOT, 'python', 'agy-patch.py'),
        pe32Path,
      ],
      { encoding: 'utf8' }
    );
    assert.equal(pyCheck32.status, 0, pyCheck32.stderr);

    // 5. windows-unlock.py directory-path restore & read-only clone overwrite in build-desktop
    const fxX64 = buildPe64Fixture({ arch: 'x86-64' });
    const homeDir = path.join(tmp, 'WinHome');
    const localAppData = path.join(homeDir, 'AppData', 'Local');
    const stateDir = path.join(localAppData, 'antigravity-region-unlock');
    const officialDir = path.join(localAppData, 'Programs', 'Antigravity');
    const clonedDir = path.join(localAppData, 'Programs', 'Antigravity-Unlocked');
    fs.mkdirSync(path.join(officialDir, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(officialDir, 'resources', 'bin', 'language_server.exe'), fxX64.buf);

    // Pre-populate clonedDir with a read-only file to test rmtree onerror handler
    fs.mkdirSync(path.join(clonedDir, 'resources', 'bin'), { recursive: true });
    const roFile = path.join(clonedDir, 'readonly.txt');
    fs.writeFileSync(roFile, 'readonly');
    fs.chmodSync(roFile, 0o444);

    const env = { ...process.env, HOME: homeDir, LOCALAPPDATA: localAppData, AG_REGION_WINDOWS_STATE_DIR: stateDir };
    const rBuild = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'windows-unlock.py'), 'build-desktop', '--from', officialDir, '--app', clonedDir],
      { encoding: 'utf8', env }
    );
    assert.equal(rBuild.status, 0, rBuild.stderr + rBuild.stdout);
    assert.equal(fs.existsSync(roFile), false);

    // Now test patch & restore passing the directory path (--binary clonedDir)
    const unpatchedClone = path.join(tmp, 'CustomClone');
    const unpatchedLs = path.join(unpatchedClone, 'resources', 'bin', 'language_server.exe');
    fs.mkdirSync(path.dirname(unpatchedLs), { recursive: true });
    fs.writeFileSync(unpatchedLs, fxX64.buf);

    const rPatchDir = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'windows-unlock.py'), 'patch', '--binary', unpatchedClone],
      { encoding: 'utf8', env }
    );
    assert.equal(rPatchDir.status, 0, rPatchDir.stderr + rPatchDir.stdout);

    const rRestoreDir = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'windows-unlock.py'), 'restore', '--binary', unpatchedClone],
      { encoding: 'utf8', env }
    );
    assert.equal(rRestoreDir.status, 0, rRestoreDir.stderr + rRestoreDir.stdout);
    assert.equal(Buffer.compare(fs.readFileSync(unpatchedLs), fxX64.buf), 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Linux Desktop ELF64 full adaptation: official system dir guards, desktop-unlock dispatcher, linux/build-unlocked-app.sh, and linux-unlock.py build-desktop', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-linux-desktop-'));
  try {
    // 1. Official Linux system package path guards (/opt/Antigravity, /usr/share/antigravity, /usr/lib/antigravity)
    assert.equal(guards.isOfficialAntigravityPath('/opt/Antigravity/resources/bin/language_server'), true);
    assert.equal(guards.isOfficialAntigravityPath('/opt/antigravity/antigravity'), true);
    assert.equal(guards.isOfficialAntigravityPath('/usr/share/antigravity/resources/bin/language_server'), true);
    assert.equal(guards.isOfficialAntigravityPath('/usr/lib/antigravity/resources/bin/language_server'), true);
    assert.equal(guards.isOfficialAntigravityPath('/opt/Antigravity-Unlocked/resources/bin/language_server'), false);
    assert.equal(
      guards.isOfficialAntigravityPath('/home/alice/.local/share/Antigravity-Unlocked/resources/bin/language_server'),
      false
    );
    assert.throws(
      () => desktopUnlock.applyDesktopRegionUnlock('/opt/Antigravity'),
      /Refusing to apply region unlock official Linux Antigravity installation/
    );

    // 2. Linux Desktop directory resolution & patching via unified desktopUnlock (node unlock.js desktop)
    const fxElf = buildElf64X64PieFixture();
    const homeDir = path.join(tmp, 'home');
    const xdgDataHome = path.join(homeDir, '.local', 'share');
    const stateDir = path.join(homeDir, '.local', 'state', 'antigravity-region-unlock');

    const fakeSrcDir = path.join(tmp, 'Antigravity-x64');
    fs.mkdirSync(path.join(fakeSrcDir, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(fakeSrcDir, 'antigravity'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fs.writeFileSync(path.join(fakeSrcDir, 'chrome-sandbox'), 'dummy-sandbox', { mode: 0o755 });
    fs.writeFileSync(path.join(fakeSrcDir, 'resources', 'bin', 'language_server'), fxElf.buf, { mode: 0o755 });

    const preSrc = desktopUnlock.analyzeDesktopRegionUnlock(fakeSrcDir);
    assert.equal(preSrc.ok, true, preSrc.error);
    assert.equal(preSrc.format, 'ELF64');
    assert.equal(preSrc.arch, 'x86-64');
    assert.equal(preSrc.status, 'unpatched');

    // 3. Test linux/build-unlocked-app.sh end-to-end (cloning, patching, shortcut creation)
    const bashCloneDir = path.join(xdgDataHome, 'Antigravity-Unlocked');
    const env = {
      ...process.env,
      HOME: homeDir,
      XDG_DATA_HOME: xdgDataHome,
      AG_REGION_LINUX_STATE_DIR: stateDir,
    };
    const rBashBuild = spawnSync(
      'bash',
      [
        path.join(ROOT, 'linux', 'build-unlocked-app.sh'),
        '--from',
        fakeSrcDir,
        '--app',
        bashCloneDir,
        '--create-shortcut',
      ],
      { encoding: 'utf8', env }
    );
    assert.equal(rBashBuild.status, 0, rBashBuild.stderr + rBashBuild.stdout);
    // Source remains unpatched, cloned language_server is patched, desktop launcher created
    assert.equal(desktopUnlock.analyzeDesktopRegionUnlock(fakeSrcDir).status, 'unpatched');
    assert.equal(desktopUnlock.analyzeDesktopRegionUnlock(bashCloneDir).status, 'patched');
    assert.equal(
      fs.existsSync(path.join(xdgDataHome, 'applications', 'antigravity-unlocked.desktop')),
      true
    );
    if (typeof process.geteuid === 'function' && process.geteuid() !== 0) {
      assert.equal(fs.existsSync(path.join(bashCloneDir, 'chrome-sandbox')), false);
    }

    // 4. Test python/linux-unlock.py build-desktop + unified unlock.js status on Linux
    const pyCloneDir = path.join(tmp, 'PyAntigravity-Unlocked');
    const rPyBuild = spawnSync(
      'python3',
      [
        path.join(ROOT, 'python', 'linux-unlock.py'),
        'build-desktop',
        '--from',
        fakeSrcDir,
        '--app',
        pyCloneDir,
        '--json',
      ],
      { encoding: 'utf8', env }
    );
    assert.equal(rPyBuild.status, 0, rPyBuild.stderr + rPyBuild.stdout);
    const pyBuildJson = JSON.parse(rPyBuild.stdout);
    assert.equal(pyBuildJson.ok, true);
    assert.equal(pyBuildJson.status, 'patched');
    // Byte-for-byte parity between bash/Node desktop patch and Python build-desktop
    assert.equal(
      Buffer.compare(
        fs.readFileSync(path.join(bashCloneDir, 'resources', 'bin', 'language_server')),
        fs.readFileSync(path.join(pyCloneDir, 'resources', 'bin', 'language_server'))
      ),
      0
    );

    if (process.platform === 'linux') {
      const rStatus = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'status', '--json'], {
        encoding: 'utf8',
        env,
      });
      assert.equal(rStatus.status, 0, rStatus.stderr);
      const statusJson = JSON.parse(rStatus.stdout);
      assert.ok(statusJson.desktopClonedApp);
      assert.equal(statusJson.desktopClonedApp.status, 'patched');
    }

    // 5. Test directory-level patch & restore via linux-unlock.py --binary <dir>
    const dirTarget = path.join(tmp, 'PortableDesktop');
    fs.mkdirSync(path.join(dirTarget, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(dirTarget, 'resources', 'bin', 'language_server'), fxElf.buf, { mode: 0o755 });

    const rDirPatch = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'linux-unlock.py'), 'patch', '--binary', dirTarget, '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rDirPatch.status, 0, rDirPatch.stderr + rDirPatch.stdout);
    assert.equal(desktopUnlock.analyzeDesktopRegionUnlock(dirTarget).status, 'patched');

    const rDirRestore = spawnSync(
      'python3',
      [path.join(ROOT, 'python', 'linux-unlock.py'), 'restore', '--binary', dirTarget, '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rDirRestore.status, 0, rDirRestore.stderr + rDirRestore.stdout);
    assert.equal(
      Buffer.compare(fs.readFileSync(path.join(dirTarget, 'resources', 'bin', 'language_server')), fxElf.buf),
      0
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
