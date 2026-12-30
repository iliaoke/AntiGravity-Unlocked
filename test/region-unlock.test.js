'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync, spawn } = require('child_process');

const ROOT = path.resolve(__dirname, '..');
const locale = require('../lib/locale');
const { sha256Buffer } = require('../lib/binary-utils');
const guards = require('../lib/guards');
const manifest = require('../lib/manifest');
const machoUnlock = require('../lib/macho-unlock');
const elfUnlock = require('../lib/elf-unlock');
const peUnlock = require('../lib/pe-unlock');
const desktopUnlock = require('../lib/desktop-unlock');
const cliUnlock = require('../lib/cli-unlock');
const vscodeUnlock = require('../lib/vscode-unlock');
const asarMinimal = require('../lib/asar-minimal');
const sshAsarUnlock = require('../lib/ssh-asar-unlock');
const postPatch = require('../lib/post-patch');
const unlockManager = require('../lib/unlock-manager');
const diagnostics = require('../lib/diagnostics');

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

function buildPe64Fixture({ arch = 'x86-64', embedAsarHash = null } = {}) {
  const certOffset = 0x5000;
  const certSize = 0x200;
  const buf = Buffer.alloc(certOffset + certSize, 0);

  const peOff = 0x80;
  const optOff = peOff + 24;
  const optSize = 240;
  const sectOff = optOff + optSize;
  const imageBase = 0x140000000n;

  buf.writeUInt16LE(0x5a4d, 0);
  buf.writeUInt32LE(peOff, 0x3c);
  buf.writeUInt32LE(0x00004550, peOff);
  buf.writeUInt16LE(arch === 'arm64' ? 0xaa64 : 0x8664, peOff + 4);
  buf.writeUInt16LE(3, peOff + 6);
  buf.writeUInt16LE(optSize, peOff + 20);
  buf.writeUInt16LE(0x0022, peOff + 22);

  buf.writeUInt16LE(0x020b, optOff);
  buf.writeBigUInt64LE(imageBase, optOff + 24);
  buf.writeUInt16LE(3, optOff + 68);
  buf.writeUInt16LE(0x8160, optOff + 70);
  buf.writeUInt32LE(16, optOff + 108);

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

test('zero-coupling & zero-Python audit: 100% pure Node.js, zero external dependencies, zero Python files or references', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
  assert.equal(fs.existsSync(path.join(ROOT, 'python')), false, 'python/ directory must not exist');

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
    'python3',
    'plistlib',
    'agy-patch.py',
    'linux-unlock.py',
    'windows-unlock.py',
    'getRemotePythonPatcherSource',
  ];

  function scanDir(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== 'test' && entry.name !== '.git') scanDir(full);
      } else {
        assert.equal(entry.name.endsWith('.py'), false, `Unexpected Python file: ${full}`);
        if (/\.(js|sh|ps1|json|md)$/.test(entry.name) || entry.name === '.gitattributes') {
          const text = fs.readFileSync(full, 'utf8');
          for (const token of forbiddenRefs) {
            assert.equal(
              text.includes(token),
              false,
              `Unexpected reference "${token}" in ${path.relative(ROOT, full)}`
            );
          }
          assert.equal(
            /\bpython\b/i.test(text),
            false,
            `Unexpected word "python" in ${path.relative(ROOT, full)}`
          );
        }
      }
    }
  }
  scanDir(ROOT);
});

test('macOS Desktop Mach-O ARM64 unlock supports .app directory resolution, macho CLI subcommand, and guards official Antigravity.app', () => {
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

    const rCli = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'macho', '--apply', appDir, '--json'],
      { encoding: 'utf8' }
    );
    assert.equal(rCli.status, 0, rCli.stderr);
    const applied = JSON.parse(rCli.stdout);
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
    assert.equal(patchedDisk.length, fxX64.certOffset);
    assert.equal(
      patchedDisk.readUInt32LE(fxX64.checksumOffset),
      peUnlock.computePeChecksum(patchedDisk, fxX64.checksumOffset)
    );
    assert.equal(patchedDisk[fxX64.allowedOffset], 0x75);
    assert.equal(patchedDisk[fxX64.inelBranchOff], 0x90);
    assert.equal(patchedDisk[fxX64.inelBranchOff + 1], 0xe9);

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

test('Windows 11 agy.exe CLI, VSCode extension, unified Node.js patch/restore, locate, and build-desktop lifecycle', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-win11-node-lifecycle-'));
  try {
    const homeDir = path.join(tmp, 'UserHome');
    const localAppData = path.join(homeDir, 'AppData', 'Local');
    const stateDir = path.join(localAppData, 'antigravity-region-unlock');
    const fxX64 = buildPe64Fixture({ arch: 'x86-64' });
    const fxArm64 = buildPe64Fixture({ arch: 'arm64' });

    // 1. Windows 11 agy.exe CLI & VSCode extension unlock + unified manifest.json recording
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
    const nodePatchedBytes = fs.readFileSync(winCliBin);

    const winVsBin = vscodeUnlock.getVSCodeAgyBinaryPath({ homeDir, platform: 'win32' });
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

    // Both cliUnlock and vscodeUnlock recorded entries into manifest.json and can be restored via runBatchRestore!
    const loadedManifest = manifest.loadBackupManifest({ stateDir });
    assert.equal(Object.keys(loadedManifest.entries).length, 2);

    const restoreAll = unlockManager.runBatchRestore({ platform: 'win32', homeDir, stateDir });
    assert.equal(restoreAll.ok, true, JSON.stringify(restoreAll));
    assert.equal(Buffer.compare(fs.readFileSync(winCliBin), fxX64.buf), 0);
    assert.equal(Buffer.compare(fs.readFileSync(winVsBin), fxArm64.buf), 0);

    // 2. node unlock.js patch (--dry-run, --out, in-place) + tamper-guarded restore + --force restore
    const targetB = path.join(tmp, 'node_agy_b.exe');
    const outPatched = path.join(tmp, 'node_agy_b.exe.patched');
    fs.writeFileSync(targetB, fxX64.buf);

    const env = { ...process.env, HOME: homeDir, LOCALAPPDATA: localAppData, AG_REGION_UNLOCK_STATE_DIR: stateDir };

    const rLocate = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'locate', '--binary', targetB, '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rLocate.status, 0, rLocate.stderr);
    const locJson = JSON.parse(rLocate.stdout);
    assert.equal(locJson.ok, true);
    assert.equal(locJson.format, 'PE');
    assert.ok(locJson.symbols['authclient.checkFreeTierEligibility']);

    const rDry = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', targetB, '--dry-run', '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rDry.status, 0, rDry.stderr);
    assert.equal(JSON.parse(rDry.stdout).results[0].status, 'would_patch');
    assert.equal(Buffer.compare(fs.readFileSync(targetB), fxX64.buf), 0);

    const rOut = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', targetB, '--out', outPatched, '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rOut.status, 0, rOut.stderr);
    assert.equal(Buffer.compare(fs.readFileSync(outPatched), nodePatchedBytes), 0);
    assert.equal(Buffer.compare(fs.readFileSync(targetB), fxX64.buf), 0);

    const rPatch = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', targetB, '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rPatch.status, 0, rPatch.stderr);
    assert.equal(Buffer.compare(fs.readFileSync(targetB), nodePatchedBytes), 0);

    // Simulate external modification to verify restore fails closed without --force, then succeeds with --force
    const tampered = Buffer.concat([nodePatchedBytes, Buffer.from([0x00, 0x00])]);
    fs.writeFileSync(targetB, tampered);
    const rRestoreBlocked = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'restore', '--binary', targetB, '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rRestoreBlocked.status, 1);

    const rRestoreForced = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'restore', '--binary', targetB, '--force', '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rRestoreForced.status, 0, rRestoreForced.stderr);
    assert.equal(Buffer.compare(fs.readFileSync(targetB), fxX64.buf), 0);

    // 3. Pure Node.js `node unlock.js build-desktop` for Windows directory layout
    const fakeOfficialWin = path.join(localAppData, 'Programs', 'Antigravity');
    const fakeClonedWin = path.join(localAppData, 'Programs', 'Antigravity-Unlocked');
    fs.mkdirSync(path.join(fakeOfficialWin, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(fakeOfficialWin, 'resources', 'bin', 'language_server.exe'), fxX64.buf);

    const rBuildDesk = spawnSync(
      process.execPath,
      [
        path.join(ROOT, 'unlock.js'),
        'build-desktop',
        '--from',
        fakeOfficialWin,
        '--app',
        fakeClonedWin,
        '--json',
      ],
      { encoding: 'utf8', env }
    );
    assert.equal(rBuildDesk.status, 0, rBuildDesk.stderr + rBuildDesk.stdout);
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

    // Verify restoring via the Homebrew wrapper symlink resolves back to brewBin cleanly!
    const brewRestore = unlockManager.runBatchRestore({
      binaries: [brewLink],
      homeDir,
      stateDir,
    });
    assert.equal(brewRestore.ok, true, JSON.stringify(brewRestore));
    assert.equal(Buffer.compare(fs.readFileSync(brewBin), fxMacho.buf), 0);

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

test('Unified unlock.js batch patch, glob discovery, status, and restore cover CLI, VSCode, Remote SSH Hub, and WSL2 .antigravity-server', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-batch-node-'));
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

    const env = {
      ...process.env,
      HOME: homeDir,
      AG_REGION_UNLOCK_STATE_DIR: stateDir,
      AGY_CLI_BIN: agyBin,
    };

    // Test --glob discovery in status
    const rGlobStatus = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'status', '--glob', path.join(homeDir, '.antigravity-*', 'bin', '*', 'language_server'), '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rGlobStatus.status, 0, rGlobStatus.stderr);
    assert.equal(JSON.parse(rGlobStatus.stdout).targets.length, 2);

    // Batch patch all discovered targets
    const rBatchPatch = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rBatchPatch.status, 0, rBatchPatch.stderr + rBatchPatch.stdout);
    const parsedPatch = JSON.parse(rBatchPatch.stdout);
    assert.equal(parsedPatch.ok, true);
    assert.ok(parsedPatch.results.length >= 4);

    // Unified status confirms all 4 surfaces are patched
    const rUnified = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'status', '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rUnified.status, 0, rUnified.stderr);
    const statusReport = JSON.parse(rUnified.stdout);
    assert.equal(statusReport.cli.status, 'patched');
    assert.equal(statusReport.vscode.status, 'patched');
    assert.equal(statusReport.linuxHubServers.length, 2);
    assert.equal(statusReport.linuxHubServers[0].status, 'patched');
    assert.equal(statusReport.linuxHubServers[1].status, 'patched');

    // Batch restore returns every single binary byte-for-byte back to original ELF64
    const rBatchRestore = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'restore', '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rBatchRestore.status, 0, rBatchRestore.stderr + rBatchRestore.stdout);
    for (const p of [agyBin, vsBin, hubBin, wslBin]) {
      assert.equal(Buffer.compare(fs.readFileSync(p), fxElf.buf), 0);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Remote SSH ASAR bootstrap injector uses pure Node.js remote patcher, syncs Windows Antigravity.exe & macOS Info.plist ElectronAsarIntegrity, and patches ELF64 via /bin/sh with zero stdout', () => {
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
    const macPlist = path.join(tmp, 'Antigravity-Unlocked.app', 'Contents', 'Info.plist');
    asarMinimal.createAsarPackage(srcDir, srcAsar);

    const origAsarSha = asarMinimal.computeAsarHeaderSha256(srcAsar);
    const fxExe = buildPe64Fixture({ arch: 'x86-64', embedAsarHash: origAsarSha });
    fs.mkdirSync(clonedWinDir, { recursive: true });
    fs.mkdirSync(path.dirname(macPlist), { recursive: true });
    fs.writeFileSync(clonedExe, fxExe.buf);
    fs.writeFileSync(
      macPlist,
      `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>CFBundleName</key>
\t<string>Antigravity</string>
\t<key>ElectronAsarIntegrity</key>
\t<dict>
\t\t<key>Resources/app.asar</key>
\t\t<dict>
\t\t\t<key>algorithm</key>
\t\t\t<string>SHA256</string>
\t\t\t<key>hash</key>
\t\t\t<string>${origAsarSha}</string>
\t\t</dict>
\t</dict>
</dict>
</plist>
`,
      'utf8'
    );

    const injected = sshAsarUnlock.injectRemoteSshRegionIntoAsar({
      srcAsar,
      destAsar,
      exePath: clonedExe,
      plistPath: macPlist,
    });
    assert.equal(injected.ok, true);
    assert.equal(injected.headerSha256.length, 64);
    assert.notEqual(injected.headerSha256, origAsarSha);
    assert.equal(injected.exeIntegritySync.updated, true);
    assert.equal(injected.plistIntegritySync.updated, true);

    // Verify Info.plist updated hash and preserved CFBundleName
    const updatedPlist = fs.readFileSync(macPlist, 'utf8');
    assert.ok(updatedPlist.includes(`<string>${injected.headerSha256}</string>`));
    assert.equal(updatedPlist.includes(origAsarSha), false);
    assert.ok(updatedPlist.includes('<string>Antigravity</string>'));

    // Also test inserting ElectronAsarIntegrity when absent in Info.plist
    const freshPlist = sshAsarUnlock.updatePlistXmlElectronAsarIntegrity(
      '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.google.antigravity</string></dict></plist>',
      injected.headerSha256
    );
    assert.ok(freshPlist.includes('<key>ElectronAsarIntegrity</key>'));
    assert.ok(freshPlist.includes(`<string>${injected.headerSha256}</string>`));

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
    const remoteDir = path.join(tmp, 'remote-hub');
    const remoteBinDir = path.join(remoteDir, 'bin', '1.0.0');
    const remoteLs = path.join(remoteBinDir, 'language_server');
    fs.mkdirSync(remoteBinDir, { recursive: true });

    const fxElf = buildElf64X64PieFixture();
    const harnessHeader = `#!/bin/sh
set -u
agy_root='${remoteDir}'
agy_bindir='${remoteBinDir}'
agy_datadir='${remoteDir}/data'
agy_daemon='${remoteDir}/daemon'
agy_disc='${remoteDir}/disc'
agy_bin='${remoteLs}'
agy_serverpath=''
agy_fail() { exit 1; }
agy_install() { cp '${path.join(tmp, 'raw_ls')}' "$agy_bin" && chmod 755 "$agy_bin"; }
agy_main() { agy_prepare; }
`;
    fs.writeFileSync(path.join(tmp, 'raw_ls'), fxElf.buf, { mode: 0o755 });
    const generatedSh = mod.build(harnessHeader, '\nagy_main; exit $?\n');
    assert.ok(generatedSh.includes('ag_reg_patch_bin()'));

    const shSyntax = spawnSync('sh', ['-n'], { input: generatedSh, encoding: 'utf8' });
    assert.equal(shSyntax.status, 0, shSyntax.stderr);

    // Execute the actual POSIX sh bootstrap hook end-to-end using Node.js on the simulated remote host!
    const shExec = spawnSync('sh', [], { input: generatedSh, encoding: 'utf8' });
    assert.equal(shExec.status, 0, shExec.stderr);
    assert.equal(shExec.stdout, '', 'Remote SSH bootstrap hook must emit ZERO bytes to stdout');
    assert.equal(elfUnlock.analyzeElfRegionUnlock(remoteLs).status, 'patched');
    assert.equal(fs.existsSync(`${remoteLs}.region_stamp`), true);

  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('regression audit: CLI flag validation, PE32 rejection, read-only overwrite, and background timer/task schedulers', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-audit-reg-'));
  try {
    const gitAttr = fs.readFileSync(path.join(ROOT, '.gitattributes'), 'utf8');
    assert.ok(gitAttr.includes('*.js text eol=lf'));

    // 2. CLI missing-value & unknown-flag validation (exit code 2)
    for (const badArgs of [
      ['status', '--bad-flag'],
      ['patch', '--binary'],
      ['restore', '--bad-flag'],
      ['build-desktop', '--from'],
      ['desktop', '--analyze', '--bad-flag'],
      ['pe', '--analyze'],
      ['pe', '--bad-flag'],
      ['elf', '--apply'],
      ['macho', '--apply'],
      ['ssh-asar', '--src-asar'],
      ['ssh-asar', '--src-asar', 'a.asar', '--exe'],
      ['ssh-asar', '--src-asar', 'a.asar', '--plist'],
      ['ssh-asar', '--src-asar', '--json'],
      ['install-timer', '--interval-minutes', '0'],
    ]) {
      const r = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), ...badArgs], { encoding: 'utf8' });
      assert.equal(r.status, 2, `Expected exit 2 for args ${JSON.stringify(badArgs)}, got ${r.status}`);
    }
    assert.throws(() => sshAsarUnlock.injectRemoteSshRegionIntoAsar({}), /源 ASAR|source ASAR/i);

    // 3. 32-bit PE32 (magic 0x10b) binary is cleanly rejected
    const pe32Buf = Buffer.alloc(0x200, 0);
    pe32Buf.writeUInt16LE(0x5a4d, 0);
    pe32Buf.writeUInt32LE(0x80, 0x3c);
    pe32Buf.writeUInt32LE(0x00004550, 0x80);
    pe32Buf.writeUInt16LE(0x014c, 0x80 + 4);
    pe32Buf.writeUInt16LE(0x00e0, 0x80 + 20);
    pe32Buf.writeUInt16LE(0x010b, 0x80 + 24);
    const pe32Path = path.join(tmp, 'dummy32.exe');
    fs.writeFileSync(pe32Path, pe32Buf);
    assert.equal(cliUnlock.isSupportedCliExecutable(pe32Path), false);
    assert.equal(cliUnlock.detectAgyCliBinary({ searchPaths: [pe32Path], platform: 'win32' }).found, false);

    // 4. Read-only clone overwrite in build-desktop + directory-path patch & restore
    const fxX64 = buildPe64Fixture({ arch: 'x86-64' });
    const homeDir = path.join(tmp, 'WinHome');
    const localAppData = path.join(homeDir, 'AppData', 'Local');
    const stateDir = path.join(localAppData, 'antigravity-region-unlock');
    const officialDir = path.join(localAppData, 'Programs', 'Antigravity');
    const clonedDir = path.join(localAppData, 'Programs', 'Antigravity-Unlocked');
    fs.mkdirSync(path.join(officialDir, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(officialDir, 'resources', 'bin', 'language_server.exe'), fxX64.buf);

    fs.mkdirSync(path.join(clonedDir, 'resources', 'bin'), { recursive: true });
    const roFile = path.join(clonedDir, 'readonly.txt');
    fs.writeFileSync(roFile, 'readonly');
    fs.chmodSync(roFile, 0o444);

    const env = { ...process.env, HOME: homeDir, LOCALAPPDATA: localAppData, AG_REGION_UNLOCK_STATE_DIR: stateDir };
    const rBuild = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'build-desktop', '--from', officialDir, '--app', clonedDir],
      { encoding: 'utf8', env }
    );
    assert.equal(rBuild.status, 0, rBuild.stderr + rBuild.stdout);
    assert.equal(fs.existsSync(roFile), false);

    const unpatchedClone = path.join(tmp, 'CustomClone');
    const unpatchedLs = path.join(unpatchedClone, 'resources', 'bin', 'language_server.exe');
    fs.mkdirSync(path.dirname(unpatchedLs), { recursive: true });
    fs.writeFileSync(unpatchedLs, fxX64.buf);

    const rPatchDir = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', unpatchedClone],
      { encoding: 'utf8', env }
    );
    assert.equal(rPatchDir.status, 0, rPatchDir.stderr + rPatchDir.stdout);

    const rRestoreDir = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'restore', '--binary', unpatchedClone],
      { encoding: 'utf8', env }
    );
    assert.equal(rRestoreDir.status, 0, rRestoreDir.stderr + rRestoreDir.stdout);
    assert.equal(Buffer.compare(fs.readFileSync(unpatchedLs), fxX64.buf), 0);

    // 5. Linux systemd --user timer & Windows schtasks task managers (pure Node.js)
    const xdgConfigHome = path.join(tmp, 'xdg-config');
    const mockSystemctlCalls = [];
    const timerInstall = unlockManager.installLinuxTimer({
      homeDir: tmp,
      xdgConfigHome,
      intervalMinutes: 15,
      spawnSync: (cmd, args) => {
        mockSystemctlCalls.push([cmd, ...args]);
        return { status: 0, stdout: 'enabled', stderr: '' };
      },
    });
    assert.equal(timerInstall.ok, true);
    assert.equal(fs.existsSync(timerInstall.servicePath), true);
    assert.equal(fs.existsSync(timerInstall.timerPath), true);
    assert.ok(fs.readFileSync(timerInstall.servicePath, 'utf8').includes('unlock.js" patch --quiet'));
    assert.ok(fs.readFileSync(timerInstall.timerPath, 'utf8').includes('OnUnitActiveSec=15min'));

    const timerStatus = unlockManager.statusLinuxTimer({
      xdgConfigHome,
      spawnSync: () => ({ status: 0, stdout: 'active (waiting)', stderr: '' }),
    });
    assert.equal(timerStatus.ok, true);

    const timerUninstall = unlockManager.uninstallLinuxTimer({
      homeDir: tmp,
      xdgConfigHome,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });
    assert.equal(timerUninstall.removed.length, 2);

    const mockSchtasksCalls = [];
    const winTaskInstall = unlockManager.installWindowsTask({
      platform: 'win32',
      stateDir,
      intervalMinutes: 12,
      spawnSync: (cmd, args) => {
        mockSchtasksCalls.push([cmd, ...args]);
        return { status: 0, stdout: 'SUCCESS', stderr: '' };
      },
    });
    assert.equal(winTaskInstall.ok, true);
    assert.equal(fs.existsSync(winTaskInstall.launcherPath), true);
    const vbsRaw = fs.readFileSync(winTaskInstall.launcherPath);
    assert.equal(vbsRaw[0], 0xff);
    assert.equal(vbsRaw[1], 0xfe);
    assert.ok(vbsRaw.subarray(2).toString('utf16le').includes('patch --quiet'));
    assert.ok(mockSchtasksCalls[0].includes('12'));

    const winTaskUninstall = unlockManager.uninstallWindowsTask({
      platform: 'win32',
      stateDir,
      spawnSync: () => ({ status: 0, stdout: 'SUCCESS', stderr: '' }),
    });
    assert.equal(winTaskUninstall.ok, true);
    assert.equal(fs.existsSync(winTaskInstall.launcherPath), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('Linux Desktop ELF64 full adaptation: official system dir guards and node unlock.js build-desktop', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-linux-desktop-'));
  try {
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

    const fxElf = buildElf64X64PieFixture();
    const homeDir = path.join(tmp, 'home');
    const xdgDataHome = path.join(homeDir, '.local', 'share');
    const stateDir = path.join(homeDir, '.local', 'state', 'antigravity-region-unlock');

    const fakeSrcDir = path.join(tmp, 'Antigravity-x64');
    fs.mkdirSync(path.join(fakeSrcDir, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(fakeSrcDir, 'antigravity'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fs.writeFileSync(path.join(fakeSrcDir, 'chrome-sandbox'), 'dummy-sandbox', { mode: 0o755 });
    fs.writeFileSync(path.join(fakeSrcDir, 'resources', 'bin', 'language_server'), fxElf.buf, { mode: 0o755 });

    const bashCloneDir = path.join(xdgDataHome, 'Antigravity-Unlocked');
    const env = {
      ...process.env,
      HOME: homeDir,
      XDG_DATA_HOME: xdgDataHome,
      AG_REGION_UNLOCK_STATE_DIR: stateDir,
    };
    const rBashBuild = spawnSync(
      process.execPath,
      [
        path.join(ROOT, 'unlock.js'),
        'build-desktop',
        '--from',
        fakeSrcDir,
        '--app',
        bashCloneDir,
        '--create-shortcut',
      ],
      { encoding: 'utf8', env: { ...env, AG_NO_OPEN_BROWSER: '1' } }
    );
    assert.equal(rBashBuild.status, 0, rBashBuild.stderr + rBashBuild.stdout);
    assert.equal(desktopUnlock.analyzeDesktopRegionUnlock(fakeSrcDir).status, 'unpatched');
    assert.equal(desktopUnlock.analyzeDesktopRegionUnlock(bashCloneDir).status, 'patched');
    assert.equal(
      fs.existsSync(path.join(xdgDataHome, 'applications', 'antigravity-unlocked.desktop')),
      true
    );
    if (typeof process.geteuid === 'function' && process.geteuid() !== 0) {
      assert.equal(fs.existsSync(path.join(bashCloneDir, 'chrome-sandbox')), false);
    }

    const nodeCloneDir = path.join(tmp, 'NodeAntigravity-Unlocked');
    const rNodeBuild = spawnSync(
      process.execPath,
      [
        path.join(ROOT, 'unlock.js'),
        'build-desktop',
        '--from',
        fakeSrcDir,
        '--app',
        nodeCloneDir,
        '--json',
      ],
      { encoding: 'utf8', env }
    );
    assert.equal(rNodeBuild.status, 0, rNodeBuild.stderr + rNodeBuild.stdout);
    const nodeBuildJson = JSON.parse(rNodeBuild.stdout);
    assert.equal(nodeBuildJson.ok, true);
    assert.equal(nodeBuildJson.status, 'patched');
    assert.equal(
      Buffer.compare(
        fs.readFileSync(path.join(bashCloneDir, 'resources', 'bin', 'language_server')),
        fs.readFileSync(path.join(nodeCloneDir, 'resources', 'bin', 'language_server'))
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

    const dirTarget = path.join(tmp, 'PortableDesktop');
    fs.mkdirSync(path.join(dirTarget, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(dirTarget, 'resources', 'bin', 'language_server'), fxElf.buf, { mode: 0o755 });

    const rDirPatch = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', dirTarget, '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(rDirPatch.status, 0, rDirPatch.stderr + rDirPatch.stdout);
    assert.equal(desktopUnlock.analyzeDesktopRegionUnlock(dirTarget).status, 'patched');

    const rDirRestore = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'restore', '--binary', dirTarget, '--json'],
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

function buildElf64Arm64PieFixture() {
  const buf = Buffer.alloc(0x8000, 0);
  Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]).copy(buf, 0);
  buf.writeUInt16LE(3, 16); // ET_DYN (PIE)
  buf.writeUInt16LE(183, 18); // EM_AARCH64 (ARM64)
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
  buf.writeUInt32LE(0x94000080, goTextOff + valEntry);
  buf.writeUInt32LE(0xd65f03c0, goTextOff + valEntry + 4);

  const chkEntry = 0x300;
  const { allowedBranch, regionBranch } = populateArm64CheckFreeTierBody(buf, goTextOff + chkEntry);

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
      { entryoff: 0x700, name: 'pkg/authclient.afterFn' },
    ],
    0x800,
    0x04
  );

  const relaOff = 0x5000;
  const moddataVA = 0x9000;
  buf.writeBigUInt64LE(BigInt(moddataVA), relaOff + 0);
  buf.writeBigUInt64LE(0x403n, relaOff + 8); // R_AARCH64_RELATIVE
  buf.writeBigInt64LE(BigInt(pclnVA), relaOff + 16);
  buf.writeBigUInt64LE(BigInt(moddataVA + 0xa0), relaOff + 24);
  buf.writeBigUInt64LE(0x403n, relaOff + 32);
  buf.writeBigInt64LE(BigInt(goTextVA), relaOff + 40);

  const shstrOff = 0x6000;
  const shstr = '\0.text\0.rodata\0.rela.dyn\0.shstrtab\0';
  buf.write(shstr, shstrOff, 'ascii');

  writeElfSectionHeader(buf, 0x7000 + 0 * 64, { nameOff: 0, type: 0, flags: 0, addr: 0, fileOff: 0, size: 0 });
  writeElfSectionHeader(buf, 0x7000 + 1 * 64, { nameOff: 1, type: 1, flags: 6, addr: textVA, fileOff: textOff, size: 0x1800 });
  writeElfSectionHeader(buf, 0x7000 + 2 * 64, { nameOff: 7, type: 1, flags: 2, addr: pclnVA, fileOff: pclnOff, size: 0x1000 });
  writeElfSectionHeader(buf, 0x7000 + 3 * 64, { nameOff: 15, type: 4, flags: 2, addr: relaOff, fileOff: relaOff, size: 48, entsize: 24 });
  writeElfSectionHeader(buf, 0x7000 + 4 * 64, { nameOff: 25, type: 3, flags: 0, addr: 0, fileOff: shstrOff, size: shstr.length });

  return { buf, allowedBranch, regionBranch };
}

test('full cross-platform matrix verification: ELF64 ARM64 PIE, non-PATH Remote SSH node discovery, macOS .app codesign rules, and corrupted_allowed_tiers fail-closed guard', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-full-matrix-'));
  try {
    // 1. Linux / WSL2 / Remote SSH ELF64 ARM64 PIE unlock & non-PATH node discovery (~/.vscode-server/bin/*/node)
    const fxElfArm = buildElf64Arm64PieFixture();
    const armElfPath = path.join(tmp, 'language_server_linux_arm64');
    fs.writeFileSync(armElfPath, fxElfArm.buf, { mode: 0o755 });

    const preArm = elfUnlock.analyzeElfRegionUnlock(armElfPath);
    assert.equal(preArm.ok, true, preArm.error);
    assert.equal(preArm.format, 'ELF64');
    assert.equal(preArm.arch, 'arm64');
    assert.equal(preArm.goTextSource, 'rela_firstmoduledata');
    assert.equal(preArm.status, 'unpatched');

    // Simulate a bare remote Linux host where `node` is NOT in PATH, only inside ~/.vscode-server/bin/<commit>/node
    const fakeRemoteHome = path.join(tmp, 'remote-home');
    const vscodeServerBin = path.join(fakeRemoteHome, '.vscode-server', 'bin', 'commit-abc123');
    fs.mkdirSync(vscodeServerBin, { recursive: true });
    fs.symlinkSync(process.execPath, path.join(vscodeServerBin, 'node'));

    const remoteHub = path.join(fakeRemoteHome, '.antigravity-hub-server');
    const remoteBinDir = path.join(remoteHub, 'bin', '2.40.0-linux-arm64');
    const remoteLs = path.join(remoteBinDir, 'language_server');
    fs.mkdirSync(remoteBinDir, { recursive: true });

    const rawScript = `#!/bin/sh
set -u
HOME='${fakeRemoteHome}'
PATH='/bin:/usr/bin'
agy_root='${remoteHub}'
agy_bindir='${remoteBinDir}'
agy_datadir='${remoteHub}/data'
agy_daemon='${remoteHub}/daemon'
agy_disc='${remoteHub}/disc'
agy_bin='${remoteLs}'
agy_serverpath=''
agy_fail() { exit 1; }
agy_install() { cp '${armElfPath}' "$agy_bin" && chmod 755 "$agy_bin"; }
agy_main() { agy_prepare; }

agy_main; exit $?
`;
    // Note: if /usr/bin/node exists on the sandbox VM, hide PATH to empty temp bin with only sh/cp/chmod/mkdir/cat/rm/wc/tr/dirname
    const minBin = path.join(tmp, 'min-bin');
    fs.mkdirSync(minBin, { recursive: true });
    for (const tool of ['sh', 'cp', 'chmod', 'mkdir', 'cat', 'rm', 'wc', 'tr', 'dirname', 'base64']) {
      for (const sysDir of ['/bin', '/usr/bin']) {
        const p = path.join(sysDir, tool);
        if (fs.existsSync(p)) {
          fs.symlinkSync(p, path.join(minBin, tool));
          break;
        }
      }
    }
    const decorated = elfUnlock.decorateBootstrapScript(rawScript.replace("PATH='/bin:/usr/bin'", `PATH='${minBin}'`));
    const rRemoteSh = spawnSync(path.join(minBin, 'sh'), [], {
      input: decorated,
      encoding: 'utf8',
      env: { HOME: fakeRemoteHome, PATH: minBin },
    });
    assert.equal(rRemoteSh.status, 0, rRemoteSh.stderr);
    assert.equal(rRemoteSh.stdout, '');
    assert.equal(elfUnlock.analyzeElfRegionUnlock(remoteLs).status, 'patched');

    // 2. macOS .app bundle nested re-signing rules (inner language_server gets `--options runtime`, outer .app never gets `--options runtime` or `--deep`, main binary inode refreshed)
    const fxMacho = buildMachOArm64Fixture();
    const srcMacApp = path.join(tmp, 'SourceAntigravity.app');
    const dstMacApp = path.join(tmp, 'Antigravity-Unlocked.app');
    fs.mkdirSync(path.join(srcMacApp, 'Contents', 'MacOS'), { recursive: true });
    fs.mkdirSync(path.join(srcMacApp, 'Contents', 'Resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(srcMacApp, 'Contents', 'MacOS', 'Antigravity'), 'main-macho', { mode: 0o755 });
    fs.writeFileSync(path.join(srcMacApp, 'Contents', 'Resources', 'bin', 'language_server'), fxMacho.buf, { mode: 0o755 });

    const codesignCalls = [];
    const mockSpawn = (cmd, args) => {
      if (cmd === 'codesign') {
        codesignCalls.push(args);
        if (args.includes('-dv')) {
          return { status: 0, stdout: '', stderr: 'Identifier=com.google.antigravity.ls-0123456789abcdef0123456789abcdef01234567\n' };
        }
        return { status: 0, stdout: '', stderr: '' };
      }
      return spawnSync(cmd, args, { encoding: 'utf8' });
    };

    const macCloneLs = path.join(dstMacApp, 'Contents', 'Resources', 'bin', 'language_server');
    const macCloneMain = path.join(dstMacApp, 'Contents', 'MacOS', 'Antigravity');
    unlockManager.cloneDirectoryPreservePlatform(srcMacApp, dstMacApp, 'linux');
    const inodeBefore = fs.statSync(macCloneMain).ino;

    const macBatchRes = unlockManager.runBatchPatch({
      platform: 'darwin',
      binaries: [dstMacApp],
      stateDir: path.join(tmp, 'mac-state'),
      spawnSync: mockSpawn,
    });
    assert.equal(macBatchRes.ok, true, JSON.stringify(macBatchRes));
    assert.equal(macBatchRes.results[0].signed, true);
    const inodeAfter = fs.statSync(macCloneMain).ino;
    assert.notEqual(inodeAfter, inodeBefore, 'Main executable inode must be refreshed before re-signing');

    const lsSignCall = codesignCalls.find((a) => a.includes('--sign') && a.includes(macCloneLs));
    const appSignCall = codesignCalls.find((a) => a.includes('--sign') && a.includes(dstMacApp));
    assert.ok(lsSignCall, 'inner language_server must be signed');
    assert.ok(lsSignCall.includes('runtime'), 'inner language_server must include --options runtime');
    assert.ok(lsSignCall.includes('com.google.antigravity.ls'), '40-hex suffix stripped from codesign identifier');
    assert.ok(appSignCall, 'outer .app bundle must be signed');
    assert.equal(appSignCall.includes('runtime'), false, 'outer .app must NOT use --options runtime');
    assert.equal(appSignCall.includes('--deep'), false, 'outer .app must NOT use --deep');

    // 3. Fail-closed safety fuse: corrupted `allowedTiers` loop immediately aborts across ARM64 & x86-64
    const corruptedArm = Buffer.from(fxMacho.buf);
    const armOff26 = ((fxMacho.allowedBranch - 0x10) - fxMacho.allowedBranch) / 4;
    corruptedArm.writeUInt32LE((0x14000000 | (armOff26 & 0x03ffffff)) >>> 0, fxMacho.allowedBranch);
    const badArmRes = machoUnlock.analyzeRegionUnlock(corruptedArm);
    assert.equal(badArmRes.ok, false);
    assert.equal(badArmRes.status, 'corrupted_allowed_tiers');

    const fxPeX64 = buildPe64Fixture({ arch: 'x86-64' });
    const corruptedX64 = Buffer.from(fxPeX64.buf);
    corruptedX64[fxPeX64.allowedOffset] = 0xeb; // tamper jne -> jmp in allowedTiers
    const badX64Res = peUnlock.analyzePeRegionUnlock(corruptedX64);
    assert.equal(badX64Res.ok, false);
    assert.equal(badX64Res.status, 'corrupted_allowed_tiers');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('system locale auto-detection switches terminal logs cleanly between Chinese (zh) and English (en) across Node.js CLI and platform scripts', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-locale-test-'));
  try {
    // 1. Unit verification of parseLocaleTag & detectSystemLang priority order
    assert.equal(locale.parseLocaleTag('zh_CN.UTF-8'), 'zh');
    assert.equal(locale.parseLocaleTag('zh-Hans-CN'), 'zh');
    assert.equal(locale.parseLocaleTag('zh_TW.Big5'), 'zh');
    assert.equal(locale.parseLocaleTag('zh_CN:en_US'), 'zh');
    assert.equal(locale.parseLocaleTag('en_US:zh_CN'), 'en');
    assert.equal(locale.parseLocaleTag('en_US.UTF-8'), 'en');
    assert.equal(locale.parseLocaleTag('C'), 'en');
    assert.equal(locale.parseLocaleTag('C.UTF-8'), 'en');
    assert.equal(locale.parseLocaleTag('POSIX'), 'en');
    assert.equal(locale.parseLocaleTag(''), null);

    assert.equal(locale.detectSystemLang({ env: { LC_ALL: 'en_US.UTF-8', LANG: 'zh_CN.UTF-8' } }), 'en');
    assert.equal(locale.detectSystemLang({ env: { LC_ALL: 'zh_CN.UTF-8', LANG: 'en_US.UTF-8' } }), 'zh');
    assert.equal(locale.detectSystemLang({ env: { AG_LANG: 'en', LC_ALL: 'zh_CN.UTF-8' } }), 'en');
    assert.equal(locale.detectSystemLang({ env: {}, intlLocale: 'zh-CN' }), 'zh');
    assert.equal(locale.detectSystemLang({ env: {}, intlLocale: 'en-US' }), 'en');

    // 2. End-to-end terminal process output check (unlock.js help, status, patch, skip, restore, errors)
    const homeDir = path.join(tmp, 'home');
    const localAppData = path.join(homeDir, 'AppData', 'Local');
    const stateDir = path.join(tmp, 'state');
    const fxPe = buildPe64Fixture({ arch: 'x86-64' });
    const binEn = path.join(tmp, 'agy_en.exe');
    const binZh = path.join(tmp, 'agy_zh.exe');
    fs.writeFileSync(binEn, fxPe.buf);
    fs.writeFileSync(binZh, fxPe.buf);

    const baseEnv = {
      ...process.env,
      HOME: homeDir,
      LOCALAPPDATA: localAppData,
      AG_REGION_UNLOCK_STATE_DIR: stateDir,
    };
    delete baseEnv.AG_LANG;
    delete baseEnv.LC_ALL;
    delete baseEnv.LC_MESSAGES;
    delete baseEnv.LANGUAGE;
    delete baseEnv.LANG;

    const enEnv = { ...baseEnv, LC_ALL: 'en_US.UTF-8', LANG: 'en_US.UTF-8' };
    const zhEnv = { ...baseEnv, LC_ALL: 'zh_CN.UTF-8', LANG: 'zh_CN.UTF-8' };

    // English terminal logs must contain English text and zero CJK characters
    const enHelp = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), '--help'], {
      encoding: 'utf8',
      env: enEnv,
    });
    assert.equal(enHelp.status, 0);
    assert.ok(enHelp.stdout.includes('Commands:'));
    assert.equal(/[\u4e00-\u9fff]/.test(enHelp.stdout), false, `Unexpected CJK in English --help:\n${enHelp.stdout}`);

    const enStatus = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'status'], {
      encoding: 'utf8',
      env: enEnv,
    });
    assert.equal(enStatus.status, 0);
    assert.ok(enStatus.stdout.includes('=== Antigravity Region Unlock Status'));
    assert.equal(/[\u4e00-\u9fff]/.test(enStatus.stdout), false, `Unexpected CJK in English status:\n${enStatus.stdout}`);

    const enPatch = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'patch', '--binary', binEn], {
      encoding: 'utf8',
      env: enEnv,
    });
    assert.equal(enPatch.status, 0, enPatch.stderr);
    assert.ok(enPatch.stdout.includes('[patched]'));
    assert.ok(enPatch.stdout.includes('backup='));
    assert.equal(/[\u4e00-\u9fff]/.test(enPatch.stdout), false);

    const enSkip = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'patch', '--binary', binEn], {
      encoding: 'utf8',
      env: enEnv,
    });
    assert.equal(enSkip.status, 0);
    assert.ok(enSkip.stdout.includes('is already region-unlocked'));
    assert.equal(/[\u4e00-\u9fff]/.test(enSkip.stdout), false);

    const enErr = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'status', '--unknown-opt'], {
      encoding: 'utf8',
      env: enEnv,
    });
    assert.equal(enErr.status, 2);
    assert.ok(enErr.stderr.includes('Unknown option: --unknown-opt'));
    assert.ok(enErr.stderr.includes('Usage:'));
    assert.equal(/[\u4e00-\u9fff]/.test(enErr.stderr), false);

    // Chinese terminal logs must output Chinese text
    const zhHelp = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), '--help'], {
      encoding: 'utf8',
      env: zhEnv,
    });
    assert.equal(zhHelp.status, 0);
    assert.ok(zhHelp.stdout.includes('子命令:'));

    const zhStatus = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'status'], {
      encoding: 'utf8',
      env: zhEnv,
    });
    assert.equal(zhStatus.status, 0);
    assert.ok(zhStatus.stdout.includes('=== Antigravity 地区解锁状态'));

    const zhPatch = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'patch', '--binary', binZh], {
      encoding: 'utf8',
      env: zhEnv,
    });
    assert.equal(zhPatch.status, 0, zhPatch.stderr);
    assert.ok(zhPatch.stdout.includes('备份='));

    const zhSkip = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'patch', '--binary', binZh], {
      encoding: 'utf8',
      env: zhEnv,
    });
    assert.equal(zhSkip.status, 0);
    assert.ok(zhSkip.stdout.includes('已处于地区解锁状态'));

    const zhErr = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'status', '--unknown-opt'], {
      encoding: 'utf8',
      env: zhEnv,
    });
    assert.equal(zhErr.status, 2);
    assert.ok(zhErr.stderr.includes('未知参数: --unknown-opt'));
    assert.ok(zhErr.stderr.includes('用法:'));

    // 3. Verify scripts/*.js, Remote SSH embedded patcher, PowerShell wrappers, and Bash wrappers in both locales
    for (const scriptRel of ['cli-unlock.js', 'desktop-unlock.js', 'vscode-unlock.js']) {
      const sp = path.join(ROOT, 'scripts', scriptRel);
      const sEn = spawnSync(process.execPath, [sp, '--help'], { encoding: 'utf8', env: enEnv });
      assert.equal(sEn.status, 0, sEn.stderr);
      assert.ok(sEn.stdout.includes('Usage:'));
      assert.equal(/[\u4e00-\u9fff]/.test(sEn.stdout), false, `Unexpected CJK in ${scriptRel} English --help`);

      const sZh = spawnSync(process.execPath, [sp, '--help'], { encoding: 'utf8', env: zhEnv });
      assert.equal(sZh.status, 0, sZh.stderr);
      assert.ok(sZh.stdout.includes('用法:'));
    }

    // Verify self-contained Remote SSH patcher source embeds locale helpers cleanly
    const remotePatcherJs = path.join(tmp, 'remote-patcher.js');
    fs.writeFileSync(remotePatcherJs, elfUnlock.getRemoteNodePatcherSource(), 'utf8');
    const badElf = path.join(tmp, 'tiny.bin');
    fs.writeFileSync(badElf, 'short');
    const remErrEn = spawnSync(process.execPath, [remotePatcherJs, '--analyze', badElf], {
      encoding: 'utf8',
      env: enEnv,
    });
    assert.notEqual(remErrEn.status, 0);
    assert.ok(remErrEn.stderr.includes('Target file is too small'));
    assert.equal(/[\u4e00-\u9fff]/.test(remErrEn.stderr), false);

    const remErrZh = spawnSync(process.execPath, [remotePatcherJs, '--analyze', badElf], {
      encoding: 'utf8',
      env: zhEnv,
    });
    assert.notEqual(remErrZh.status, 0);
    assert.ok(remErrZh.stderr.includes('目标文件过小'));

  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

function buildMachOX64Fixture() {
  const buf = Buffer.alloc(0x5000, 0);
  const textOff = 0x1000;
  const textVA = 0x100000000n;

  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x01000007, 4); // CPU_TYPE_X86_64
  buf.writeUInt32LE(2, 12);
  buf.writeUInt32LE(2, 16);
  buf.writeUInt32LE(24 + 152, 20);

  buf.writeUInt32LE(0x1b, 32);
  buf.writeUInt32LE(24, 36);
  Buffer.from('11223344556677889900aabbccddeeff', 'hex').copy(buf, 40);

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
      { entryoff: 0x300, name: 'pkg/authclient.checkFreeTierEligibility' },
      { entryoff: 0x800, name: 'pkg/authclient.afterFn' },
    ],
    0x900,
    0x01
  );

  Buffer.from('e8000200004885c0c9c3', 'hex').copy(buf, textOff + 0x100);
  const { alwCmp, inelBranchOff } = populateX64CheckFreeTierBody(buf, textOff + 0x300);
  return { buf, allowedOffset: alwCmp + 4, regionBranch: inelBranchOff };
}

function buildUniversalMachOFixture() {
  const arm = buildMachOArm64Fixture();
  const x64 = buildMachOX64Fixture();
  const armOff = 0x1000;
  const x64Off = armOff + arm.buf.length;
  const fat = Buffer.alloc(x64Off + x64.buf.length, 0);

  fat.writeUInt32BE(0xcafebabe, 0);
  fat.writeUInt32BE(2, 4);

  // Slice 0: x86_64
  fat.writeUInt32BE(0x01000007, 8);
  fat.writeUInt32BE(3, 12);
  fat.writeUInt32BE(x64Off, 16);
  fat.writeUInt32BE(x64.buf.length, 20);
  fat.writeUInt32BE(12, 24);

  // Slice 1: arm64
  fat.writeUInt32BE(0x0100000c, 28);
  fat.writeUInt32BE(0, 32);
  fat.writeUInt32BE(armOff, 36);
  fat.writeUInt32BE(arm.buf.length, 40);
  fat.writeUInt32BE(14, 44);

  arm.buf.copy(fat, armOff);
  x64.buf.copy(fat, x64Off);
  return {
    buf: fat,
    armRegionBranch: armOff + arm.regionBranch,
    x64RegionBranch: x64Off + x64.regionBranch,
  };
}

test('audit fixes: status --strict default branch, idempotent double restore + macOS .app restore re-sign, and atomic codesign rollback', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-audit-fixes-1-'));
  try {
    const homeDir = path.join(tmp, 'home');
    const stateDir = path.join(tmp, 'state');
    fs.mkdirSync(homeDir, { recursive: true });
    const env = {
      ...process.env,
      HOME: homeDir,
      USERPROFILE: homeDir,
      LOCALAPPDATA: path.join(homeDir, 'AppData', 'Local'),
      XDG_DATA_HOME: path.join(homeDir, '.local', 'share'),
      AG_REGION_UNLOCK_STATE_DIR: stateDir,
      PATH: '', // isolate from any host agy
    };
    delete env.AGY_CLI_BIN;

    // 1. `node unlock.js status --strict` without filter flags must exit 1 when no patched targets exist
    const rStrictEmpty = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'status', '--strict', '--quiet'],
      { encoding: 'utf8', env }
    );
    assert.equal(rStrictEmpty.status, 1, 'status --strict must exit 1 when zero targets are found');

    const fxElf = buildElf64X64PieFixture();
    const vsBin = path.join(homeDir, '.gemini', 'bin', process.platform === 'win32' ? 'agy.exe' : 'agy');
    fs.mkdirSync(path.dirname(vsBin), { recursive: true });
    fs.writeFileSync(
      vsBin,
      process.platform === 'win32' ? buildPe64Fixture({ arch: 'x86-64' }).buf : fxElf.buf,
      { mode: 0o755 }
    );

    const rStrictUnpatched = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'status', '--strict', '--quiet'],
      { encoding: 'utf8', env }
    );
    assert.equal(rStrictUnpatched.status, 1, 'status --strict must exit 1 when target is unpatched');

    const rPatch = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'patch', '--quiet'], {
      encoding: 'utf8',
      env,
    });
    assert.equal(rPatch.status, 0, rPatch.stderr);

    const rStrictPatched = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'status', '--strict', '--quiet'],
      { encoding: 'utf8', env }
    );
    assert.equal(rStrictPatched.status, 0, 'status --strict must exit 0 once all discovered targets are patched');

    // 2. Running `restore` twice in a row must be idempotent (both exit 0)
    const rRestore1 = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'restore', '--json'], {
      encoding: 'utf8',
      env,
    });
    assert.equal(rRestore1.status, 0, rRestore1.stderr);
    const res1Json = JSON.parse(rRestore1.stdout);
    assert.equal(res1Json.ok, true);
    assert.equal(res1Json.results[0].changed, true);

    const rRestore2 = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'restore', '--json'], {
      encoding: 'utf8',
      env,
    });
    assert.equal(rRestore2.status, 0, rRestore2.stderr);
    const res2Json = JSON.parse(rRestore2.stdout);
    assert.equal(res2Json.ok, true);
    assert.equal(res2Json.results[0].changed, false);
    assert.equal(res2Json.results[0].alreadyRestored, true);

    // 3. macOS .app bundle restore re-signs the enclosing .app bundle seal
    const fxMacho = buildMachOArm64Fixture();
    const macApp = path.join(tmp, 'ClonedRestore.app');
    const macLs = path.join(macApp, 'Contents', 'Resources', 'bin', 'language_server');
    fs.mkdirSync(path.dirname(macLs), { recursive: true });
    fs.mkdirSync(path.join(macApp, 'Contents', 'MacOS'), { recursive: true });
    fs.writeFileSync(path.join(macApp, 'Contents', 'MacOS', 'Antigravity'), 'main', { mode: 0o755 });
    fs.writeFileSync(macLs, fxMacho.buf, { mode: 0o755 });

    const signCalls = [];
    const mockMacSpawn = (cmd, args) => {
      if (cmd === 'codesign') {
        signCalls.push(args);
        return { status: 0, stdout: '', stderr: '' };
      }
      return { status: 0, stdout: '', stderr: '' };
    };
    const macState = path.join(tmp, 'mac-restore-state');
    const macPatch = unlockManager.runBatchPatch({
      platform: 'darwin',
      binaries: [macApp],
      stateDir: macState,
      spawnSync: mockMacSpawn,
    });
    assert.equal(macPatch.ok, true);
    signCalls.length = 0;

    const macRestore = unlockManager.runBatchRestore({
      platform: 'darwin',
      binaries: [macApp],
      stateDir: macState,
      spawnSync: mockMacSpawn,
    });
    assert.equal(macRestore.ok, true);
    assert.equal(macRestore.results[0].signed, true);
    assert.ok(signCalls.some((a) => a.includes('--sign') && a.includes(macApp)), 'enclosing .app re-signed after restore');

    // 4. Atomic codesign failure rollback: failing codesign must leave target binary completely unmodified on disk
    const cliMacPath = path.join(tmp, 'agy_mac');
    fs.writeFileSync(cliMacPath, fxMacho.buf, { mode: 0o755 });
    const failingCodesignSpawn = (cmd, args) => {
      if (cmd === 'codesign' && args.includes('--sign')) {
        return { status: 1, stdout: '', stderr: 'simulated codesign failure' };
      }
      if (cmd === 'codesign' && args.includes('--entitlements')) {
        return {
          status: 0,
          stdout: '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.security.network.client</key><true/></dict></plist>',
          stderr: '',
        };
      }
      return { status: 0, stdout: '', stderr: 'Identifier=com.google.agy\n' };
    };
    const failApply = cliUnlock.applyAgyCliUnlock({
      binaryPath: cliMacPath,
      platform: 'darwin',
      stateDir: path.join(tmp, 'fail-sign-state'),
      spawnSync: failingCodesignSpawn,
    });
    assert.equal(failApply.ok, false);
    assert.equal(Buffer.compare(fs.readFileSync(cliMacPath), fxMacho.buf), 0, 'target file must remain untouched on codesign failure');

    // Succeeding codesign preserves extracted entitlements and signs tmpPath before rename
    const seenEntArgs = [];
    const okCodesignSpawn = (cmd, args) => {
      if (cmd === 'codesign') {
        seenEntArgs.push(args);
        if (args.includes('--entitlements') && args.includes('-')) {
          return {
            status: 0,
            stdout: '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.security.network.client</key><true/></dict></plist>',
            stderr: '',
          };
        }
        return { status: 0, stdout: '', stderr: 'Identifier=com.google.agy\n' };
      }
      return { status: 0, stdout: '', stderr: '' };
    };
    const okApply = cliUnlock.applyAgyCliUnlock({
      binaryPath: cliMacPath,
      platform: 'darwin',
      stateDir: path.join(tmp, 'ok-sign-state'),
      spawnSync: okCodesignSpawn,
    });
    assert.equal(okApply.ok, true, okApply.error);
    assert.equal(okApply.signed, true);
    const signInvocation = seenEntArgs.find((a) => a.includes('--sign'));
    assert.ok(signInvocation && signInvocation.includes('--entitlements'), 'entitlements preserved during CLI codesign');
    assert.ok(signInvocation[signInvocation.length - 1].includes('.region_cli_tmp_'), 'codesign ran on tmpPath before atomic rename');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('audit fixes: x86-64 epilogue 0xe8 frame-size decoding, ASAR per-file integrity & unpacked dirs, Remote SSH legacy Node < 18 skip & stamp invalidation', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-audit-fixes-2-'));
  try {
    // 1. x86-64 `isX64EarlyReturnNil` with 0xe8 / 0xc3 frame offsets vs real `call` opcode
    const binaryUtils = require('../lib/binary-utils');
    // xor eax, eax; add rsp, 0xe8; ret
    assert.equal(
      binaryUtils.isX64EarlyReturnNil(Buffer.from('31c04881c4e8000000c3', 'hex'), 0, 10),
      true
    );
    // xor eax, eax; xor ebx, ebx; mov rbp, [rsp+0xe0]; add rsp, 0xe8; ret
    assert.equal(
      binaryUtils.isX64EarlyReturnNil(
        Buffer.from('31c031db488bac24e00000004881c4e8000000c3', 'hex'),
        0,
        20
      ),
      true
    );
    // xor eax, eax; call +0x10; ret -> must return false
    assert.equal(
      binaryUtils.isX64EarlyReturnNil(Buffer.from('31c0e810000000c3', 'hex'), 0, 8),
      false
    );

    // Full ELF64 fixture where allowedTiers uses `xor eax, eax; add rsp, 0xe8; ret` and alwExit > tailEnd + 0x10
    const fxElf232 = buildElf64X64PieFixture();
    const chkBase = 0x1080 + 0x300;
    const alwTop = chkBase + 0x20;
    const alwCmp = chkBase + 0x38;
    const alwRet = alwCmp + 25;
    const alwExit = alwRet + 0x30;
    fxElf232.buf[alwTop + 3] = 0x7e;
    fxElf232.buf.writeInt8(alwExit - (alwTop + 5), alwTop + 4);
    fxElf232.buf[alwCmp + 23] = 0xeb;
    fxElf232.buf.writeInt8(alwRet - (alwCmp + 25), alwCmp + 24);
    Buffer.from('31c04881c4e8000000c3', 'hex').copy(fxElf232.buf, alwRet);
    const analyzed232 = elfUnlock.analyzeElfRegionUnlock(fxElf232.buf);
    assert.equal(analyzed232.ok, true, analyzed232.error);
    assert.equal(analyzed232.allowedTiersCount, 1);

    // 2. ASAR per-file SHA-256 `integrity` (packed, empty, multi-block, unpacked) & unpacked directory metadata
    const asarSrc = path.join(tmp, 'asar-src');
    fs.mkdirSync(path.join(asarSrc, 'dist', 'remote'), { recursive: true });
    fs.mkdirSync(path.join(asarSrc, 'native_unpacked'), { recursive: true });
    fs.writeFileSync(
      path.join(asarSrc, 'dist', 'remote', 'bootstrapScript.js'),
      `'use strict';\nfunction build(header, SCRIPT_BODY) {\n  return header + SCRIPT_BODY;\n}\nmodule.exports = { build };\n`
    );
    fs.writeFileSync(path.join(asarSrc, 'empty.txt'), '');
    fs.writeFileSync(path.join(asarSrc, 'multi.bin'), Buffer.alloc(3000, 0x5a));
    fs.writeFileSync(path.join(asarSrc, 'native_unpacked', 'pty.node'), 'native-addon-bytes');

    const baseAsar = path.join(tmp, 'base.asar');
    asarMinimal.createAsarPackage(asarSrc, baseAsar, {
      unpack: (rel) => rel.startsWith('native_unpacked/'),
      unpackDir: (rel) => rel === 'native_unpacked',
      blockSize: 1024,
    });
    const baseHdr = asarMinimal.readAsarHeader(baseAsar).header;
    assert.equal(baseHdr.files.native_unpacked.unpacked, true, 'unpacked directory must carry unpacked: true');
    assert.equal(baseHdr.files['empty.txt'].integrity.blocks.length, 1);
    assert.equal(baseHdr.files['multi.bin'].integrity.blockSize, 1024);
    assert.equal(baseHdr.files['multi.bin'].integrity.blocks.length, 3);
    assert.equal(
      baseHdr.files.native_unpacked.files['pty.node'].integrity.hash,
      require('crypto').createHash('sha256').update('native-addon-bytes').digest('hex')
    );

    const outAsar = path.join(tmp, 'injected.asar');
    const sshInjectRes = sshAsarUnlock.injectRemoteSshRegionIntoAsar({
      srcAsar: baseAsar,
      destAsar: outAsar,
    });
    assert.equal(sshInjectRes.ok, true, sshInjectRes.error);
    const outHdr = asarMinimal.readAsarHeader(outAsar).header;
    assert.equal(outHdr.files.native_unpacked.unpacked, true);
    assert.equal(outHdr.files['multi.bin'].integrity.blockSize, 1024);
    assert.ok(outHdr.files.dist.files['region-ssh-bootstrap.js'].integrity.hash.length === 64);

    // 3. Remote SSH skips legacy Node < 18 in PATH and re-patches when binary is overwritten in place
    const fakeHome = path.join(tmp, 'ssh-home');
    const legacyBin = path.join(tmp, 'legacy-bin');
    const goodVsNodeDir = path.join(fakeHome, '.vscode-server', 'bin', 'commit-modern');
    const remoteHub = path.join(fakeHome, '.antigravity-hub-server');
    const remoteBinDir = path.join(remoteHub, 'bin', '2.41.0');
    const remoteLs = path.join(remoteBinDir, 'language_server');
    fs.mkdirSync(legacyBin, { recursive: true });
    fs.mkdirSync(goodVsNodeDir, { recursive: true });
    fs.mkdirSync(remoteBinDir, { recursive: true });

    for (const tool of ['sh', 'cp', 'chmod', 'mkdir', 'cat', 'rm', 'wc', 'tr', 'dirname', 'base64', 'stat']) {
      for (const sysDir of ['/bin', '/usr/bin']) {
        const p = path.join(sysDir, tool);
        if (fs.existsSync(p)) {
          fs.symlinkSync(p, path.join(legacyBin, tool));
          break;
        }
      }
    }
    // Fake legacy `/usr/bin/node` reporting Node v12.22.9 (exits 1 on version >= 18 check, crashes if invoked on patcher)
    const fakeNode12 = path.join(legacyBin, 'node');
    fs.writeFileSync(
      fakeNode12,
      `#!/bin/sh\nif [ "$1" = "-e" ]; then exit 1; fi\necho "legacy node 12 crash" >&2\nexit 1\n`,
      { mode: 0o755 }
    );
    fs.symlinkSync(process.execPath, path.join(goodVsNodeDir, 'node'));

    const rawElfPath = path.join(tmp, 'orig_ls');
    fs.writeFileSync(rawElfPath, fxElf232.buf, { mode: 0o755 });

    const bootstrapTpl = `#!/bin/sh
set -u
HOME='${fakeHome}'
PATH='${legacyBin}'
agy_root='${remoteHub}'
agy_bindir='${remoteBinDir}'
agy_datadir='${remoteHub}/data'
agy_daemon='${remoteHub}/daemon'
agy_disc='${remoteHub}/disc'
agy_bin='${remoteLs}'
agy_serverpath=''
agy_fail() { exit 1; }
agy_install() { cp '${rawElfPath}' "$agy_bin" && chmod 755 "$agy_bin"; }
agy_main() { agy_prepare; }

agy_main; exit $?
`;
    const decoratedSh = elfUnlock.decorateBootstrapScript(bootstrapTpl);
    const run1 = spawnSync(path.join(legacyBin, 'sh'), [], {
      input: decoratedSh,
      encoding: 'utf8',
      env: { HOME: fakeHome, PATH: legacyBin },
    });
    assert.equal(run1.status, 0, run1.stderr);
    assert.equal(run1.stdout, '');
    assert.equal(elfUnlock.analyzeElfRegionUnlock(remoteLs).status, 'patched');
    assert.equal(fs.existsSync(`${remoteLs}.region_skip`), false);

    // Overwrite `rawElfPath` with trailing zero padding (simulating an in-place reinstall of unpatched binary while .region_stamp exists)
    fs.writeFileSync(rawElfPath, Buffer.concat([fxElf232.buf, Buffer.alloc(16, 0)]), { mode: 0o755 });
    const run2 = spawnSync(path.join(legacyBin, 'sh'), [], {
      input: decoratedSh,
      encoding: 'utf8',
      env: { HOME: fakeHome, PATH: legacyBin },
    });
    assert.equal(run2.status, 0, run2.stderr);
    assert.equal(elfUnlock.analyzeElfRegionUnlock(remoteLs).status, 'patched', 'in-place overwritten binary must invalidate old stamp and re-patch');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('audit fixes: macOS Intel x86-64 & Universal2 Fat Mach-O, Java .class rejection, shifted PE moduledata, bidirectional PE ASAR hash sync, and macOS symlink PID matching', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-audit-fixes-3-'));
  try {
    // 1. Java .class (0xCAFEBABE, major version 61) must NEVER be misidentified as Universal Mach-O
    const javaClass = Buffer.alloc(128, 0);
    javaClass.writeUInt32BE(0xcafebabe, 0);
    javaClass.writeUInt16BE(0, 4);
    javaClass.writeUInt16BE(61, 6); // Java 17
    const javaClassPath = path.join(tmp, 'Main.class');
    fs.writeFileSync(javaClassPath, javaClass);
    assert.equal(machoUnlock.isMachOBuffer(javaClass), false);
    assert.equal(cliUnlock.isSupportedCliExecutable(javaClassPath), false);

    // 2. macOS Intel x86-64 Mach-O & Universal2 (x86-64 + arm64) Fat Mach-O unlock
    const fxMacX64 = buildMachOX64Fixture();
    const macX64Path = path.join(tmp, 'language_server_macos_x64');
    fs.writeFileSync(macX64Path, fxMacX64.buf, { mode: 0o755 });
    const preX64 = machoUnlock.analyzeRegionUnlock(macX64Path);
    assert.equal(preX64.ok, true, preX64.error);
    assert.equal(preX64.arch, 'x86-64');
    assert.equal(preX64.status, 'unpatched');
    const appX64 = machoUnlock.applyRegionUnlock(macX64Path);
    assert.equal(appX64.ok, true, appX64.error);
    assert.equal(machoUnlock.analyzeRegionUnlock(macX64Path).status, 'patched');

    const fxUniv = buildUniversalMachOFixture();
    const univPath = path.join(tmp, 'agy_universal');
    fs.writeFileSync(univPath, fxUniv.buf, { mode: 0o755 });
    assert.equal(cliUnlock.isSupportedCliExecutable(univPath), true);
    const preUniv = cliUnlock.analyzeAgyCli(univPath, { skipCodesign: true });
    assert.equal(preUniv.status, 'unpatched');
    assert.equal(preUniv.arch, 'universal(x86-64+arm64)');

    const appUniv = cliUnlock.applyAgyCliUnlock({
      binaryPath: univPath,
      stateDir: path.join(tmp, 'univ-state'),
      skipCodesign: true,
    });
    assert.equal(appUniv.ok, true, appUniv.error);
    assert.equal(appUniv.changed, true);
    const patchedUnivBuf = fs.readFileSync(univPath);
    assert.equal((patchedUnivBuf.readUInt32LE(fxUniv.armRegionBranch) & 0xfc000000) >>> 0, 0x14000000);
    assert.equal(patchedUnivBuf[fxUniv.x64RegionBranch], 0x90);
    assert.equal(patchedUnivBuf[fxUniv.x64RegionBranch + 1], 0xe9);

    // 3. Shifted PE32+ `runtime.moduledata` layout (`ftab` @ +0x98, `minpc` @ +0xc0, `text` @ +0xd0)
    const fxPeShifted = buildPe64Fixture({ arch: 'x86-64' });
    const dataOff = 0x4000;
    const modOff = dataOff + 0x80;
    const pclnVA = fxPeShifted.buf.readBigUInt64LE(modOff + 0x00);
    const ftabVA = fxPeShifted.buf.readBigUInt64LE(modOff + 0x80);
    const goTextVA = fxPeShifted.buf.readBigUInt64LE(modOff + 0xb0);
    fxPeShifted.buf.fill(0, modOff, modOff + 0x100);
    fxPeShifted.buf.writeBigUInt64LE(pclnVA, modOff + 0x00);
    fxPeShifted.buf.writeBigUInt64LE(ftabVA, modOff + 0x98);
    fxPeShifted.buf.writeBigUInt64LE(5n, modOff + 0xa0); // ftab.len
    fxPeShifted.buf.writeBigUInt64LE(5n, modOff + 0xa8); // ftab.cap
    fxPeShifted.buf.writeBigUInt64LE(goTextVA, modOff + 0xc0); // minpc
    fxPeShifted.buf.writeBigUInt64LE(goTextVA + 0x800n, modOff + 0xc8); // maxpc
    fxPeShifted.buf.writeBigUInt64LE(goTextVA, modOff + 0xd0); // text
    const shiftedRes = peUnlock.analyzePeRegionUnlock(fxPeShifted.buf);
    assert.equal(shiftedRes.ok, true, shiftedRes.error);
    assert.equal(shiftedRes.goTextSource, 'pe_firstmoduledata');

    // 4. Bidirectional Windows PE `INTEGRITY/ELECTRONASAR` sync (`value` before `file` + `default_app.asar` untouched)
    const oldAsarHash = '1'.repeat(64);
    const newAsarHash = '2'.repeat(64);
    const defaultAsarHash = '3'.repeat(64);
    const fxPeExe = buildPe64Fixture({ arch: 'x86-64' });
    const customIntegrityJson = JSON.stringify([
      { alg: 'SHA256', value: defaultAsarHash, file: 'resources\\default_app.asar' },
      { alg: 'SHA256', value: oldAsarHash, file: 'resources\\app.asar' },
    ]);
    fxPeExe.buf.write(customIntegrityJson, 0x2000 + 0xc00, 'utf8');
    const customExePath = path.join(tmp, 'Antigravity.exe');
    fs.writeFileSync(customExePath, fxPeExe.buf);
    const syncRes = peUnlock.syncWindowsExeAsarIntegrity(customExePath, oldAsarHash, newAsarHash);
    assert.equal(syncRes.ok, true, syncRes.error);
    assert.equal(syncRes.updated, true);
    const syncedExeText = fs.readFileSync(customExePath).toString('latin1');
    assert.ok(syncedExeText.includes(newAsarHash));
    assert.ok(syncedExeText.includes(defaultAsarHash));
    assert.equal(syncedExeText.includes(oldAsarHash), false);

    // 5. macOS `detectRunningPids` resolves symlinked CLI `comm` back to real target binary
    const realMacBin = fs.realpathSync(macX64Path);
    const symMacBin = path.join(tmp, 'symlink-agy');
    fs.symlinkSync(realMacBin, symMacBin);
    const pidMap = unlockManager.detectRunningPids([realMacBin], {
      platform: 'darwin',
      spawnSync: () => ({ status: 0, stdout: `  4242 ${symMacBin}\n`, stderr: '' }),
    });
    assert.deepEqual(pidMap[realMacBin], [4242]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('standalone Antigravity IDE adaptation: official path guards, <= 2.5.5 bundled language_server_* clone, and >= 2.6.0 shared ~/.gemini/bin/agy backend across Windows, macOS & Linux', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-standalone-ide-'));
  try {
    // 1. Official read-only guards cover Antigravity IDE.app and hyphenated antigravity-ide paths
    assert.equal(guards.isOfficialAntigravityPath('/Applications/Antigravity IDE.app/Contents/MacOS/Antigravity IDE'), true);
    assert.equal(guards.isOfficialAntigravityPath('C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity IDE\\Antigravity IDE.exe'), true);
    assert.equal(guards.isOfficialAntigravityPath('C:\\Users\\Alice\\AppData\\Local\\Programs\\antigravity-ide\\Antigravity IDE.exe'), true);
    assert.equal(guards.isOfficialAntigravityPath('/opt/antigravity-ide/antigravity-ide'), true);
    assert.equal(guards.isOfficialAntigravityPath('/usr/share/antigravity-ide/antigravity-ide'), true);

    const fxPe = buildPe64Fixture({ arch: 'x86-64' });
    const fxElf = buildElf64X64PieFixture();

    // 2. Legacy Antigravity IDE <= 2.5.5 (with bundled resources/app/extensions/antigravity/bin/language_server_windows_x64.exe)
    const winHomeLegacy = path.join(tmp, 'win-legacy-home');
    const winLocalLegacy = path.join(winHomeLegacy, 'AppData', 'Local');
    const legacyIdeDir = path.join(winLocalLegacy, 'Programs', 'Antigravity IDE');
    const legacyIdeLs = path.join(
      legacyIdeDir,
      'resources',
      'app',
      'extensions',
      'antigravity',
      'bin',
      'language_server_windows_x64.exe'
    );
    fs.mkdirSync(path.dirname(legacyIdeLs), { recursive: true });
    fs.writeFileSync(path.join(legacyIdeDir, 'Antigravity IDE.exe'), 'ide-shell');
    fs.writeFileSync(legacyIdeLs, fxPe.buf);

    assert.equal(
      unlockManager.detectOfficialDesktopSourceDir({
        platform: 'win32',
        homeDir: winHomeLegacy,
        localAppData: winLocalLegacy,
      }),
      path.resolve(legacyIdeDir)
    );
    const clonedLegacyDir = path.join(winLocalLegacy, 'Programs', 'Antigravity-Unlocked');
    const legacyBuild = unlockManager.runBuildDesktop({
      platform: 'win32',
      homeDir: winHomeLegacy,
      localAppData: winLocalLegacy,
      appDir: clonedLegacyDir,
    });
    assert.equal(legacyBuild.ok, true);
    assert.equal(legacyBuild.mode, 'cloned_desktop');
    assert.equal(desktopUnlock.analyzeDesktopRegionUnlock(clonedLegacyDir).status, 'patched');
    assert.equal(desktopUnlock.analyzeDesktopRegionUnlock(legacyIdeDir).status, 'unpatched');

    // 3. Modern standalone Antigravity IDE >= 2.6.0 (no bundled language_server; spawns ~/.gemini/bin/agy[.exe] --hub)
    const winHomeModern = path.join(tmp, 'win-modern-home');
    const winLocalModern = path.join(winHomeModern, 'AppData', 'Local');
    const winStateModern = path.join(winLocalModern, 'antigravity-region-unlock');
    const modernIdeDir = path.join(winLocalModern, 'Programs', 'Antigravity IDE');
    fs.mkdirSync(modernIdeDir, { recursive: true });
    fs.writeFileSync(path.join(modernIdeDir, 'Antigravity IDE.exe'), 'ide-2.10-shell');

    assert.equal(unlockManager.isStandaloneIdeInstallWithoutLs(modernIdeDir), true);
    assert.equal(
      unlockManager.detectOfficialDesktopSourceDir({
        platform: 'win32',
        homeDir: winHomeModern,
        localAppData: winLocalModern,
      }),
      null
    );
    assert.equal(
      unlockManager.detectStandaloneIdeWithoutBundledLs({
        platform: 'win32',
        homeDir: winHomeModern,
        localAppData: winLocalModern,
      }),
      path.resolve(modernIdeDir)
    );

    // 3a. Before first launch (shared ~/.gemini/bin/agy.exe not downloaded yet) -> clear actionable guidance
    assert.throws(
      () =>
        unlockManager.runBuildDesktop({
          platform: 'win32',
          homeDir: winHomeModern,
          localAppData: winLocalModern,
          stateDir: winStateModern,
        }),
      /Antigravity IDE 2\.6\+/
    );

    // 3b. Once ~/.gemini/bin/agy.exe exists -> `build-desktop` unlocks shared backend without creating redundant clone
    const sharedWinAgy = vscodeUnlock.getVSCodeAgyBinaryPath({ homeDir: winHomeModern, platform: 'win32' });
    fs.mkdirSync(path.dirname(sharedWinAgy), { recursive: true });
    fs.writeFileSync(sharedWinAgy, fxPe.buf);

    const modernBuild = unlockManager.runBuildDesktop({
      platform: 'win32',
      homeDir: winHomeModern,
      localAppData: winLocalModern,
      stateDir: winStateModern,
    });
    assert.equal(modernBuild.ok, true);
    assert.equal(modernBuild.mode, 'shared_agy_backend');
    assert.equal(modernBuild.status, 'patched');
    assert.equal(modernBuild.changed, true);
    assert.equal(
      fs.existsSync(path.join(winLocalModern, 'Programs', 'Antigravity-Unlocked')),
      false,
      'Standalone IDE 2.6+ must not create a redundant cloned app directory'
    );
    assert.equal(peUnlock.analyzePeRegionUnlock(sharedWinAgy).status, 'patched');

    // Recorded in manifest.json so `restore` rolls it back cleanly
    const restoredModern = unlockManager.runBatchRestore({
      platform: 'win32',
      homeDir: winHomeModern,
      stateDir: winStateModern,
    });
    assert.equal(restoredModern.ok, true);
    assert.equal(Buffer.compare(fs.readFileSync(sharedWinAgy), fxPe.buf), 0);

    // 3c. Linux `node unlock.js build-desktop` & `node unlock.js status --strict` end-to-end on ~/opt/Antigravity-IDE
    const linHome = path.join(tmp, 'lin-modern-home');
    const linXdgData = path.join(linHome, '.local', 'share');
    const linState = path.join(linHome, '.local', 'state', 'antigravity-region-unlock');
    const linIdeDir = path.join(linHome, 'opt', 'Antigravity-IDE');
    const linSharedAgy = path.join(linHome, '.gemini', 'bin', 'agy');
    fs.mkdirSync(linIdeDir, { recursive: true });
    fs.mkdirSync(path.dirname(linSharedAgy), { recursive: true });
    fs.writeFileSync(path.join(linIdeDir, 'antigravity-ide'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    fs.writeFileSync(linSharedAgy, fxElf.buf, { mode: 0o755 });

    const linEnv = {
      ...process.env,
      HOME: linHome,
      XDG_DATA_HOME: linXdgData,
      AG_REGION_UNLOCK_STATE_DIR: linState,
      PATH: '/usr/local/bin:/usr/bin:/bin',
    };
    delete linEnv.AGY_CLI_BIN;

    const rLinBash = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'build-desktop'], {
      encoding: 'utf8',
      env: { ...linEnv, AG_NO_OPEN_BROWSER: '1' },
    });
    assert.equal(rLinBash.status, 0, rLinBash.stderr + rLinBash.stdout);
    assert.ok(rLinBash.stdout.includes('[ide-agy]'));
    assert.equal(elfUnlock.analyzeElfRegionUnlock(linSharedAgy).status, 'patched');
    assert.equal(fs.existsSync(path.join(linXdgData, 'Antigravity-Unlocked')), false);

    // 3d. Coexistence: when BOTH Antigravity App (with language_server) AND Antigravity IDE 2.6+ are installed,
    // `detectOfficialDesktopSourceDir` prioritizes Antigravity App so `build-desktop` still builds the App clone.
    const appDirWithLs = path.join(winLocalModern, 'Programs', 'Antigravity');
    fs.mkdirSync(path.join(appDirWithLs, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(appDirWithLs, 'resources', 'bin', 'language_server.exe'), fxPe.buf);
    assert.equal(
      unlockManager.detectOfficialDesktopSourceDir({
        platform: 'win32',
        homeDir: winHomeModern,
        localAppData: winLocalModern,
      }),
      path.resolve(appDirWithLs)
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('post-patch notification opens project GitHub URL in default browser and outputs 求stars!!! after successful patch', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-post-patch-'));
  try {
    assert.equal(postPatch.PROJECT_URL, 'https://github.com/iliaoke/AntiGravity-Unlocked');
    assert.throws(() => postPatch.sanitizeHttpUrl('file:///etc/passwd'), /Invalid project HTTP/);

    // 1. Localized terminal message verification (zh vs en)
    const zhMsg = postPatch.getPostPatchMessage({ lang: 'zh' });
    assert.ok(zhMsg.includes('求stars!!!'), `Expected 求stars!!! in zh message, got: ${zhMsg}`);
    assert.ok(zhMsg.includes(postPatch.PROJECT_URL));

    const enMsg = postPatch.getPostPatchMessage({ lang: 'en' });
    assert.ok(enMsg.includes(postPatch.PROJECT_URL));
    assert.equal(/[\u4e00-\u9fff]/.test(enMsg), false);

    // 2. Cross-platform default browser launcher resolution (Windows, macOS, Linux Desktop, WSL2, headless Linux)
    const fakeStat = () => ({ isFile: () => true });
    const winRundll = postPatch.resolveBrowserLaunchCommand(postPatch.PROJECT_URL, {
      platform: 'win32',
      env: { SystemRoot: 'C:\\Windows' },
      existsSync: (p) => p === 'C:\\Windows\\System32\\rundll32.exe',
      statSync: fakeStat,
    });
    assert.equal(winRundll.command, 'C:\\Windows\\System32\\rundll32.exe');
    assert.deepEqual(winRundll.args, ['url.dll,FileProtocolHandler', postPatch.PROJECT_URL]);

    const winCmdFallback = postPatch.resolveBrowserLaunchCommand(postPatch.PROJECT_URL, {
      platform: 'win32',
      env: { ComSpec: 'C:\\Windows\\System32\\cmd.exe', PATH: '' },
      existsSync: () => false,
      statSync: fakeStat,
    });
    assert.equal(winCmdFallback.command, 'C:\\Windows\\System32\\cmd.exe');
    assert.deepEqual(winCmdFallback.args, ['/c', 'start', '""', `"${postPatch.PROJECT_URL}"`]);

    const macOpen = postPatch.resolveBrowserLaunchCommand(postPatch.PROJECT_URL, {
      platform: 'darwin',
      env: {},
      existsSync: (p) => p === '/usr/bin/open',
      statSync: fakeStat,
    });
    assert.equal(macOpen.command, '/usr/bin/open');
    assert.deepEqual(macOpen.args, [postPatch.PROJECT_URL]);

    const linuxDesktop = postPatch.resolveBrowserLaunchCommand(postPatch.PROJECT_URL, {
      platform: 'linux',
      procVersion: 'Linux version 6.8.0-generic',
      env: { DISPLAY: ':0', PATH: '/usr/bin:/bin' },
      existsSync: (p) => p === '/usr/bin/xdg-open',
      statSync: fakeStat,
    });
    assert.equal(linuxDesktop.command, '/usr/bin/xdg-open');
    assert.deepEqual(linuxDesktop.args, [postPatch.PROJECT_URL]);

    const linuxHeadless = postPatch.resolveBrowserLaunchCommand(postPatch.PROJECT_URL, {
      platform: 'linux',
      procVersion: 'Linux version 6.8.0-generic',
      env: { PATH: '/usr/bin:/bin' },
      existsSync: () => true,
      statSync: fakeStat,
    });
    assert.equal(linuxHeadless, null);

    const wslCmd = postPatch.resolveBrowserLaunchCommand(postPatch.PROJECT_URL, {
      platform: 'linux',
      procVersion: 'Linux version 5.15.153.1-microsoft-standard-WSL2',
      env: { WSL_DISTRO_NAME: 'Ubuntu', PATH: '/usr/bin' },
      existsSync: (p) => p === '/mnt/c/Windows/System32/rundll32.exe',
      statSync: fakeStat,
    });
    assert.equal(wslCmd.command, '/mnt/c/Windows/System32/rundll32.exe');
    assert.deepEqual(wslCmd.args, ['url.dll,FileProtocolHandler', postPatch.PROJECT_URL]);

    // 3. notifyPatchSuccess unit behavior: interactive vs quiet/json vs wrapper marker suppression
    const logs = [];
    const spawned = [];
    let unrefCalled = false;
    const notifyRes = postPatch.notifyPatchSuccess({
      lang: 'zh',
      env: {},
      openBrowser: true,
      platform: 'darwin',
      existsSync: (p) => p === '/usr/bin/open',
      log: (line) => logs.push(line),
      spawn: (cmd, args, opts) => {
        spawned.push({ cmd, args, opts });
        return {
          on() {},
          unref() {
            unrefCalled = true;
          },
        };
      },
    });
    assert.equal(notifyRes.notified, true);
    assert.equal(notifyRes.openedBrowser, true);
    assert.equal(unrefCalled, true);
    assert.equal(logs.length, 1);
    assert.ok(logs[0].includes('求stars!!!'));
    assert.equal(spawned.length, 1);
    assert.equal(spawned[0].cmd, '/usr/bin/open');
    assert.deepEqual(spawned[0].args, [postPatch.PROJECT_URL]);

    assert.equal(postPatch.notifyPatchSuccess({ quiet: true, env: {} }).notified, false);
    assert.equal(postPatch.notifyPatchSuccess({ json: true, env: {} }).notified, false);

    const markerFile = path.join(tmp, 'wrapper-patched.flag');
    const suppressedLogs = [];
    const supRes = postPatch.notifyPatchSuccess({
      env: { AG_SUPPRESS_POST_PATCH: '1', AG_POST_PATCH_MARKER: markerFile },
      log: (l) => suppressedLogs.push(l),
    });
    assert.equal(supRes.notified, false);
    assert.equal(suppressedLogs.length, 0);
    assert.equal(fs.existsSync(markerFile), true);

    // 4. End-to-end CLI & PowerShell wrapper verification (with AG_NO_OPEN_BROWSER=1 so no host browser pops open)
    const homeDir = path.join(tmp, 'home');
    const localAppData = path.join(homeDir, 'AppData', 'Local');
    const stateDir = path.join(tmp, 'state');
    fs.mkdirSync(homeDir, { recursive: true });
    const fxPe = buildPe64Fixture({ arch: 'x86-64' });

    const targetCli = path.join(localAppData, 'agy', 'bin', 'agy.exe');
    fs.mkdirSync(path.dirname(targetCli), { recursive: true });
    fs.writeFileSync(targetCli, fxPe.buf);

    const zhEnv = {
      ...process.env,
      HOME: homeDir,
      USERPROFILE: homeDir,
      LOCALAPPDATA: localAppData,
      AG_REGION_UNLOCK_STATE_DIR: stateDir,
      AG_LANG: 'zh_CN',
      AG_NO_OPEN_BROWSER: '1',
      PATH: process.env.PATH,
    };
    delete zhEnv.AG_SUPPRESS_POST_PATCH;
    delete zhEnv.AG_POST_PATCH_MARKER;

    const countOccurrences = (haystack, needle) => haystack.split(needle).length - 1;

    // --dry-run must NOT emit 求stars!!!
    const rDry = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', targetCli, '--dry-run'],
      { encoding: 'utf8', env: zhEnv }
    );
    assert.equal(rDry.status, 0, rDry.stderr);
    assert.equal(rDry.stdout.includes('求stars!!!'), false);

    // Real patch emits 求stars!!! + project URL once at the end
    const rPatch = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', targetCli],
      { encoding: 'utf8', env: zhEnv }
    );
    assert.equal(rPatch.status, 0, rPatch.stderr);
    assert.equal(countOccurrences(rPatch.stdout, '求stars!!!'), 1);
    assert.ok(rPatch.stdout.includes(postPatch.PROJECT_URL));

    // --quiet and --json and restore and status must NOT emit 求stars!!!
    const rQuiet = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', targetCli, '--quiet'],
      { encoding: 'utf8', env: zhEnv }
    );
    assert.equal(rQuiet.status, 0);
    assert.equal(rQuiet.stdout.trim(), '');

    const rJson = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', targetCli, '--json'],
      { encoding: 'utf8', env: zhEnv }
    );
    assert.equal(rJson.status, 0);
    assert.equal(JSON.parse(rJson.stdout).ok, true);

    const rRestore = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'restore', '--binary', targetCli],
      { encoding: 'utf8', env: zhEnv }
    );
    assert.equal(rRestore.status, 0, rRestore.stderr);
    assert.equal(rRestore.stdout.includes('求stars!!!'), false);

  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('issue #1: agy >= 1.5.28 continue-capture free-tier loop layout (je/b.eq + mismatch trampoline + NOP padding) on x86-64 and ARM64', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-issue1-1528-'));
  try {
    // 1. x86-64 ELF64 PIE fixture modeled after agy 1.5.28 checkFreeTierEligibility
    const fxX64 = buildElf64X64PieFixture();
    const chkStart = 0x1080 + 0x300;
    // Clear the classic ineligibleTiers region [chkStart + 0xa0, chkStart + 0x1c0)
    fxX64.buf.fill(0, chkStart + 0xa0, chkStart + 0x1c0);

    const inelTop = chkStart + 0xa0;
    const inelCmp = chkStart + 0x120;
    const inelBranchOff = inelCmp + 4;
    const trampOff = inelCmp + 38; // 0x26 bytes after inelCmp
    const inelExit = trampOff + 8; // 3-byte mov + 5-byte jmp

    // loopTop: inc rcx; cmp rdi, rcx; jle inelExit
    Buffer.from('48ffc14839cf', 'hex').copy(fxX64.buf, inelTop);
    fxX64.buf[inelTop + 6] = 0x0f;
    fxX64.buf[inelTop + 7] = 0x8e;
    fxX64.buf.writeInt32LE(inelExit - (inelTop + 12), inelTop + 8);

    // cmp r9, 9; jne trampOff; movabs r9, "free-tie"; cmp [r8], r9; jne trampOff;
    // cmp byte ptr [r8+8], 'r'; 6-byte nop (66 0f 1f 44 00 00); je inelTop
    Buffer.from('4983f909', 'hex').copy(fxX64.buf, inelCmp);
    fxX64.buf[inelBranchOff] = 0x75;
    fxX64.buf.writeInt8(trampOff - (inelBranchOff + 2), inelBranchOff + 1);
    Buffer.from('49b9667265652d746965', 'hex').copy(fxX64.buf, inelCmp + 6);
    Buffer.from('4d3908', 'hex').copy(fxX64.buf, inelCmp + 16);
    fxX64.buf[inelCmp + 19] = 0x75;
    fxX64.buf.writeInt8(trampOff - (inelCmp + 21), inelCmp + 20);
    Buffer.from('4180780872', 'hex').copy(fxX64.buf, inelCmp + 21);
    Buffer.from('660f1f440000', 'hex').copy(fxX64.buf, inelCmp + 26); // 6-byte alignment NOP
    fxX64.buf[inelCmp + 32] = 0x0f;
    fxX64.buf[inelCmp + 33] = 0x84; // je inelTop
    fxX64.buf.writeInt32LE(inelTop - (inelCmp + 38), inelCmp + 34);

    // Mismatch trampoline: mov rax, rsi; jmp inelTop
    Buffer.from('4889f0', 'hex').copy(fxX64.buf, trampOff);
    fxX64.buf[trampOff + 3] = 0xe9;
    fxX64.buf.writeInt32LE(inelTop - (trampOff + 8), trampOff + 4);

    const preX64 = elfUnlock.analyzeElfRegionUnlock(fxX64.buf);
    assert.equal(preX64.ok, true, preX64.error);
    assert.equal(preX64.arch, 'x86-64');
    assert.equal(preX64.status, 'unpatched');
    assert.equal(preX64.branchOffset, inelBranchOff);
    assert.equal(preX64.targetOffset, trampOff);
    assert.equal(preX64.allowedTiersCount, 1);

    const patchedX64 = elfUnlock.patchElfBuffer(fxX64.buf);
    assert.equal(patchedX64.ok, true, patchedX64.region && patchedX64.region.error);
    assert.equal(patchedX64.modified, true);
    assert.equal(patchedX64.buffer[inelBranchOff], 0xeb);
    assert.equal(patchedX64.buffer[fxX64.alwCmp + 4], 0x75, 'allowedTiers branch must remain untouched');
    const postX64 = elfUnlock.analyzeElfRegionUnlock(patchedX64.buffer);
    assert.equal(postX64.ok, true);
    assert.equal(postX64.status, 'patched');
    assert.equal(postX64.branchOffset, inelBranchOff);

    // Fail-closed: tampering with allowedTiers must trigger ALLOWED_TIERS_MODIFIED
    const corruptedX64 = Buffer.from(fxX64.buf);
    corruptedX64[fxX64.alwCmp + 4] = 0xeb;
    const corruptedRes = elfUnlock.analyzeElfRegionUnlock(corruptedX64);
    assert.equal(corruptedRes.ok, false);
    assert.equal(corruptedRes.code, 'ALLOWED_TIERS_MODIFIED');

    // Embedded Remote SSH patcher must also patch the x86-64 1.5.28 fixture cleanly
    const remoteScript = path.join(tmp, 'remote-patcher.js');
    const remoteBin = path.join(tmp, 'agy-1528-x64');
    fs.writeFileSync(remoteScript, elfUnlock.getRemoteNodePatcherSource(), 'utf8');
    fs.writeFileSync(remoteBin, fxX64.buf, { mode: 0o755 });
    const rRemote = spawnSync(process.execPath, [remoteScript, remoteBin], { encoding: 'utf8' });
    assert.equal(rRemote.status, 0, rRemote.stderr);
    assert.equal(JSON.parse(rRemote.stdout).ok, true);
    assert.equal(elfUnlock.analyzeElfRegionUnlock(remoteBin).status, 'patched');

    // 2. ARM64 ELF64 PIE fixture modeled after agy 1.5.28 checkFreeTierEligibility
    const fxArm = buildElf64Arm64PieFixture();
    const armFnStart = 0x1080 + 0x300;
    fxArm.buf.fill(0, armFnStart + 0xc0, armFnStart + 0x160);

    const armTop = armFnStart + 0xc0;
    const armP = armFnStart + 0x100;
    const armTramp = armP + 0x20;
    const armExit = armTramp + 8;

    // loopTop: b.ge armExit
    fxArm.buf.writeUInt32LE(encodeArm64BCond(0x0a, armTop + 0x08, armExit), armTop + 0x08);
    // cmp x4, #9; b.ne armTramp; movz "fr"; cmp x4, x5; b.ne armTramp; ldrb; cmp w3, #'r'; b.eq armTop
    fxArm.buf.writeUInt32LE(0xf100249f, armP);
    fxArm.buf.writeUInt32LE(encodeArm64BCond(0x01, armP + 4, armTramp), armP + 4);
    fxArm.buf.writeUInt32LE(0xd28e4cc5, armP + 8);
    fxArm.buf.writeUInt32LE(0xeb05009f, armP + 12);
    fxArm.buf.writeUInt32LE(encodeArm64BCond(0x01, armP + 16, armTramp), armP + 16);
    fxArm.buf.writeUInt32LE(0x39402063, armP + 20);
    fxArm.buf.writeUInt32LE(0x7101c87f, armP + 24);
    fxArm.buf.writeUInt32LE(encodeArm64BCond(0x00, armP + 28, armTop), armP + 28);
    // Mismatch trampoline: mov x11, x2; b armTop
    fxArm.buf.writeUInt32LE(0xaa0203eb, armTramp);
    const armBackOff26 = (armTop - (armTramp + 4)) / 4;
    fxArm.buf.writeUInt32LE((0x14000000 | (armBackOff26 & 0x03ffffff)) >>> 0, armTramp + 4);

    const preArm = elfUnlock.analyzeElfRegionUnlock(fxArm.buf);
    assert.equal(preArm.ok, true, preArm.error);
    assert.equal(preArm.arch, 'arm64');
    assert.equal(preArm.status, 'unpatched');
    assert.equal(preArm.branchOffset, armP + 4);
    assert.equal(preArm.targetOffset, armTramp);
    assert.equal(preArm.allowedTiersCount, 1);

    const patchedArm = elfUnlock.patchElfBuffer(fxArm.buf);
    assert.equal(patchedArm.ok, true, patchedArm.region && patchedArm.region.error);
    assert.equal(patchedArm.modified, true);
    const postArm = elfUnlock.analyzeElfRegionUnlock(patchedArm.buffer);
    assert.equal(postArm.ok, true);
    assert.equal(postArm.status, 'patched');
    assert.equal(postArm.branchOffset, armP + 4);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('cross-platform compatibility diagnostics: structured terminal logs across OS/clients, zero CJK in English, --json/--quiet safety, and Remote SSH log payload', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-diagnostics-'));
  try {
    // 1. Unit tests for runtime hints & bilingual diagnostic block
    const hints = diagnostics.detectRuntimeHints({
      platform: 'linux',
      env: { WSL_DISTRO_NAME: 'Ubuntu', SSH_CONNECTION: '1.2.3.4 22', VSCODE_IPC_HOOK_CLI: '/tmp/vs.sock' },
    });
    assert.deepEqual(hints, ['WSL2', 'SSH', 'VSCode-Terminal']);

    const prevLang = process.env.AG_LANG;
    try {
      process.env.AG_LANG = 'en_US';
      const enBlock = diagnostics.formatDiagnosticBlock(
        {
          ok: false,
          code: 'PATTERN_NOT_FOUND',
          status: 'pattern_missing',
          format: 'ELF64',
          arch: 'x86-64',
          targetPath: '/tmp/fake-agy',
          sha256: 'a'.repeat(64),
          goTextSource: 'rela_firstmoduledata',
          fnName: 'pkg/authclient.checkFreeTierEligibility',
          fnStart: 0x1000,
          fnEnd: 0x1720,
          hasFreeTieConst: true,
          allowedTiersCount: 1,
          candidatesCount: 1,
          candidateSummary: [{ relOff: '+0x38', state: 'unpatched', hasMatchBody: false, isAllowedExit: true }],
          error: 'x86-64 free-tier region restriction branch not found',
        },
        { command: 'vscode --apply', client: 'vscode-agy' }
      );
      assert.equal(/[\u4e00-\u9fff]/.test(enBlock), false, `English diagnostic block must not contain CJK: ${enBlock}`);
      assert.ok(enBlock.includes('code=PATTERN_NOT_FOUND'));
      assert.ok(enBlock.includes('goText=rela_firstmoduledata'));
      assert.ok(enBlock.includes('hasFreeTieConst=true'));
      assert.ok(enBlock.includes('allowedTiers=1'));
      assert.ok(enBlock.includes('+0x38(unpatched,allowed)'));

      process.env.AG_LANG = 'zh_CN';
      const zhBlock = diagnostics.formatDiagnosticBlock(
        { ok: false, code: 'ALLOWED_TIERS_MODIFIED', status: 'corrupted_allowed_tiers', error: 'allowedTiers modified' },
        { command: 'cli --apply', client: 'agy-cli' }
      );
      assert.ok(zhBlock.includes('兼容性诊断信息'));
      assert.ok(zhBlock.includes('code=ALLOWED_TIERS_MODIFIED'));
    } finally {
      if (prevLang === undefined) delete process.env.AG_LANG;
      else process.env.AG_LANG = prevLang;
    }

    // 2. printDiagnosticBlock strictly suppresses output under --json and --quiet
    const captured = [];
    assert.equal(diagnostics.printDiagnosticBlock({ ok: false, error: 'x' }, { json: true }, (s) => captured.push(s)), false);
    assert.equal(diagnostics.printDiagnosticBlock({ ok: false, error: 'x' }, { quiet: true }, (s) => captured.push(s)), false);
    assert.equal(captured.length, 0);

    // 3. End-to-end CLI failure on an incompatible ELF64 binary (ineligibleTiers cleared -> PATTERN_NOT_FOUND)
    const fxBroken = buildElf64X64PieFixture();
    const chkStart = 0x1080 + 0x300;
    fxBroken.buf.fill(0, chkStart + 0xa0, chkStart + 0x1c0);
    const brokenPath = path.join(tmp, 'agy-incompatible');
    fs.writeFileSync(brokenPath, fxBroken.buf, { mode: 0o755 });

    // 3a. English terminal output includes full diagnostic block with zero CJK
    const rEn = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'elf', '--analyze', brokenPath],
      { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US' } }
    );
    assert.equal(rEn.status, 1);
    assert.equal(/[\u4e00-\u9fff]/.test(rEn.stdout + rEn.stderr), false, rEn.stderr);
    assert.ok(rEn.stderr.includes('Compatibility Diagnostics'), rEn.stderr);
    assert.ok(rEn.stderr.includes('code=PATTERN_NOT_FOUND'), rEn.stderr);
    assert.ok(rEn.stderr.includes('pkg/authclient.checkFreeTierEligibility'), rEn.stderr);
    assert.ok(rEn.stderr.includes('allowedTiers=1'), rEn.stderr);

    // 3b. --json mode stays valid JSON with enriched diagnostic fields and zero stderr diagnostic block
    const rJson = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'elf', '--analyze', brokenPath, '--json'],
      { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US' } }
    );
    assert.equal(rJson.status, 1);
    const parsed = JSON.parse(rJson.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, 'PATTERN_NOT_FOUND');
    assert.equal(parsed.allowedTiersCount, 1);
    assert.equal(parsed.candidatesCount, 1);
    assert.equal(Array.isArray(parsed.candidateSummary), true);
    assert.equal(rJson.stderr.includes('Compatibility Diagnostics'), false);

    // 3c. `unlock.js patch --binary <broken> --quiet` suppresses diagnostic block
    const rQuiet = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', brokenPath, '--quiet'],
      { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US', AG_REGION_UNLOCK_STATE_DIR: path.join(tmp, 'st') } }
    );
    assert.equal(rQuiet.status, 1);
    assert.equal(rQuiet.stderr.includes('Compatibility Diagnostics'), false);

    // 3d. Remote SSH embedded patcher logs structured diagnostic JSON to stderr on failure
    const remoteScript = path.join(tmp, 'remote-diag.js');
    fs.writeFileSync(remoteScript, elfUnlock.getRemoteNodePatcherSource(), 'utf8');
    const rRemote = spawnSync(process.execPath, [remoteScript, '--analyze', brokenPath], { encoding: 'utf8' });
    assert.notEqual(rRemote.status, 0);
    assert.ok(rRemote.stderr.includes('[region-unlock] diagnostic:'), rRemote.stderr);
    assert.ok(rRemote.stderr.includes('"code":"PATTERN_NOT_FOUND"'), rRemote.stderr);

    // 3e. Exception catch path under --json emits valid JSON on stdout and no diagnostic block on stderr
    const rThrowJson = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'elf', '--apply', '/opt/antigravity/language_server', '--json'],
      { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US' } }
    );
    assert.equal(rThrowJson.status, 1);
    const parsedThrow = JSON.parse(rThrowJson.stdout);
    assert.equal(parsedThrow.ok, false);
    assert.equal(typeof parsedThrow.error, 'string');
    assert.equal(rThrowJson.stderr.includes('Compatibility Diagnostics'), false);

    // 3f. Exception catch path without --json prints diagnostic block on stderr
    const rThrowText = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'elf', '--apply', '/opt/antigravity/language_server'],
      { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US' } }
    );
    assert.equal(rThrowText.status, 1);
    assert.ok(rThrowText.stderr.includes('Compatibility Diagnostics'), rThrowText.stderr);
    assert.equal(/[\u4e00-\u9fff]/.test(rThrowText.stdout + rThrowText.stderr), false, rThrowText.stderr);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('unified cross-platform CLI: unlock, binary auto-detect, remove-desktop, restore --include-desktop, and OS-dispatched schedule (Windows/macOS/Linux)', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-unified-cli-'));
  try {
    // 1. Unified package.json scripts use cross-platform `node unlock.js`
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    for (const [k, cmd] of Object.entries(pkg.scripts)) {
      if (k === 'test') continue;
      assert.ok(cmd.startsWith('node unlock.js '), `script ${k} should use unified node unlock.js: ${cmd}`);
    }

    // 2. Auto-detect binary format via `node unlock.js binary` across PE32+, Mach-O, and ELF64
    const peBin = path.join(tmp, 'sample.exe');
    const machoBin = path.join(tmp, 'sample_macho');
    const elfBin = path.join(tmp, 'sample_elf');
    fs.writeFileSync(peBin, buildPe64Fixture({ arch: 'x64' }).buf);
    fs.writeFileSync(machoBin, buildMachOArm64Fixture().buf);
    fs.writeFileSync(elfBin, buildElf64X64PieFixture().buf);

    for (const [binPath, expectedKind] of [
      [peBin, 'pe'],
      [machoBin, 'macho'],
      [elfBin, 'elf'],
    ]) {
      const rAnalyze = spawnSync(
        process.execPath,
        [path.join(ROOT, 'unlock.js'), 'binary', '--analyze', binPath, '--json'],
        { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US', AG_NO_OPEN_BROWSER: '1' } }
      );
      assert.equal(rAnalyze.status, 0, rAnalyze.stderr);
      const parsedAnalyze = JSON.parse(rAnalyze.stdout);
      assert.equal(parsedAnalyze.ok, true);
      assert.equal(parsedAnalyze.kind, expectedKind);
      assert.equal(parsedAnalyze.status, 'unpatched');

      const rApply = spawnSync(
        process.execPath,
        [path.join(ROOT, 'unlock.js'), 'binary', '--apply', binPath, '--json'],
        { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US', AG_NO_OPEN_BROWSER: '1' } }
      );
      assert.equal(rApply.status, 0, rApply.stderr);
      const parsedApply = JSON.parse(rApply.stdout);
      assert.equal(parsedApply.ok, true);
      assert.equal(parsedApply.kind, expectedKind);
    }

    // 3. Unified schedule auto-dispatch across win32 (schtasks), darwin (launchd), and linux (systemd)
    const fakeHome = path.join(tmp, 'home');
    const fakeState = path.join(tmp, 'state');
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(fakeState, { recursive: true });

    const calls = [];
    const mockSpawn = (cmd, args) => {
      calls.push([cmd, args]);
      return { status: 0, stdout: 'OK', stderr: '' };
    };

    const winSched = unlockManager.installSchedule({
      platform: 'win32',
      intervalMinutes: 15,
      stateDir: fakeState,
      spawnSync: mockSpawn,
    });
    assert.equal(winSched.ok, true);
    assert.equal(winSched.scheduler, 'schtasks');
    assert.ok(fs.existsSync(winSched.launcherPath));
    const winUninst = unlockManager.uninstallSchedule({
      platform: 'win32',
      stateDir: fakeState,
      spawnSync: mockSpawn,
    });
    assert.equal(winUninst.ok, true);
    assert.equal(winUninst.scheduler, 'schtasks');

    const macSched = unlockManager.installSchedule({
      platform: 'darwin',
      intervalMinutes: 12,
      homeDir: fakeHome,
      stateDir: fakeState,
      spawnSync: mockSpawn,
    });
    assert.equal(macSched.ok, true);
    assert.equal(macSched.scheduler, 'launchd');
    assert.ok(fs.existsSync(macSched.plistPath));
    const plistText = fs.readFileSync(macSched.plistPath, 'utf8');
    assert.ok(plistText.includes('<integer>720</integer>'));
    assert.ok(plistText.includes(unlockManager.MACOS_LAUNCH_AGENT_LABEL));
    const macStatus = unlockManager.statusSchedule({
      platform: 'darwin',
      homeDir: fakeHome,
      spawnSync: mockSpawn,
    });
    assert.equal(macStatus.ok, true);
    assert.equal(macStatus.plistExists, true);
    const macUninst = unlockManager.uninstallSchedule({
      platform: 'darwin',
      homeDir: fakeHome,
      spawnSync: mockSpawn,
    });
    assert.equal(macUninst.ok, true);
    assert.equal(fs.existsSync(macSched.plistPath), false);

    const linSched = unlockManager.installSchedule({
      platform: 'linux',
      intervalMinutes: 8,
      homeDir: fakeHome,
      spawnSync: mockSpawn,
    });
    assert.equal(linSched.ok, true);
    assert.equal(linSched.scheduler, 'systemd');
    assert.ok(fs.existsSync(linSched.servicePath));
    assert.ok(fs.existsSync(linSched.timerPath));
    const linUninst = unlockManager.uninstallSchedule({
      platform: 'linux',
      homeDir: fakeHome,
      spawnSync: mockSpawn,
    });
    assert.equal(linUninst.ok, true);
    assert.equal(fs.existsSync(linSched.timerPath), false);

    // 4. Unified `unlock` + `remove-desktop` + official-path guard + English zero-CJK check
    const officialMock = path.join(tmp, 'official-src');
    fs.mkdirSync(path.join(officialMock, 'resources', 'bin'), { recursive: true });
    fs.writeFileSync(path.join(officialMock, 'antigravity'), '#!/bin/sh\n', { mode: 0o755 });
    fs.writeFileSync(path.join(officialMock, 'resources', 'bin', 'language_server'), buildElf64X64PieFixture().buf, { mode: 0o755 });

    const clonedTarget = path.join(tmp, 'Antigravity-Unlocked-Test');
    const rUnlock = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'unlock', '--from', officialMock, '--app', clonedTarget, '--create-shortcut', '--no-cli', '--no-vscode', '--no-hub'],
      {
        encoding: 'utf8',
        env: {
          ...process.env,
          HOME: fakeHome,
          XDG_DATA_HOME: path.join(fakeHome, '.local', 'share'),
          AG_REGION_UNLOCK_STATE_DIR: fakeState,
          AG_LANG: 'en_US',
          AG_NO_OPEN_BROWSER: '1',
        },
      }
    );
    assert.equal(rUnlock.status, 0, rUnlock.stderr);
    assert.ok(fs.existsSync(clonedTarget));
    assert.equal(/[\u4e00-\u9fff]/.test(rUnlock.stdout + rUnlock.stderr), false, rUnlock.stdout + rUnlock.stderr);

    const rRemove = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'remove-desktop', '--app', clonedTarget],
      {
        encoding: 'utf8',
        env: {
          ...process.env,
          HOME: fakeHome,
          XDG_DATA_HOME: path.join(fakeHome, '.local', 'share'),
          AG_LANG: 'en_US',
        },
      }
    );
    assert.equal(rRemove.status, 0, rRemove.stderr);
    assert.equal(fs.existsSync(clonedTarget), false);
    assert.equal(/[\u4e00-\u9fff]/.test(rRemove.stdout + rRemove.stderr), false, rRemove.stdout + rRemove.stderr);

    // Safety guard: remove-desktop must refuse official install paths
    const rGuard = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'remove-desktop', '--app', '/opt/Antigravity'],
      { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US' } }
    );
    assert.equal(rGuard.status, 1);

    // Verify signWindowsPeFiles passes valid PowerShell Cert:\ paths and escaped \| delimiter
    let capturedPsCmd = '';
    unlockManager.signWindowsPeFiles(['C:\\App\\language_server.exe'], {
      spawnSync: (_cmd, args) => {
        capturedPsCmd = args[args.length - 1];
        return { status: 0, stdout: '', stderr: '' };
      },
    });
    assert.ok(capturedPsCmd.includes('Cert:\\CurrentUser\\My'), capturedPsCmd);
    assert.ok(capturedPsCmd.includes('Cert:\\LocalMachine\\My'), capturedPsCmd);
    assert.ok(capturedPsCmd.includes('-split "\\|"'), capturedPsCmd);

    // Verify binary --analyze resolves a Desktop directory target without EISDIR
    const dirAnalyze = unlockManager.analyzeBinaryFile(officialMock);
    assert.equal(dirAnalyze.ok, true);
    assert.equal(dirAnalyze.kind, 'elf');
    assert.equal(dirAnalyze.status, 'unpatched');

    // Help output in English has zero CJK characters
    const rHelpEn = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), '--help'],
      { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US' } }
    );
    assert.equal(rHelpEn.status, 0);
    assert.equal(/[\u4e00-\u9fff]/.test(rHelpEn.stdout + rHelpEn.stderr), false, rHelpEn.stdout);

    // Idempotent second run of restore --include-desktop when no backups & desktop copy already absent
    const rRestore2 = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'restore', '--include-desktop', '--app', path.join(tmp, 'nonexistent-desktop-copy'), '--json'],
      { encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US', AG_REGION_UNLOCK_STATE_DIR: path.join(tmp, 'empty-state') } }
    );
    assert.equal(rRestore2.status, 0, rRestore2.stdout + rRestore2.stderr);
    const parsedRestore2 = JSON.parse(rRestore2.stdout);
    assert.equal(parsedRestore2.ok, true);
    assert.equal(parsedRestore2.desktopCleanup.existed, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('managed runtime staging & OS-native path triggers (systemd .path / launchd WatchPaths) with self-stage guard and cleanup', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-path-trigger-'));
  try {
    const geminiBin = path.join(tmp, '.gemini', 'bin');
    fs.mkdirSync(geminiBin, { recursive: true });

    const xdgConfigHome = path.join(tmp, 'xdg-config');
    const xdgStateHome = path.join(tmp, 'xdg-state');

    // 1. Linux systemd --user .path unit + staged runtime (unlock.js + lib/ + scripts/)
    const linInstall = unlockManager.installLinuxTimer({
      homeDir: tmp,
      xdgConfigHome,
      xdgStateHome,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });
    assert.equal(linInstall.ok, true);
    assert.equal(linInstall.triggerMode, 'path');
    assert.equal(fs.existsSync(linInstall.pathUnitPath), true);
    assert.equal(fs.existsSync(linInstall.servicePath), true);
    assert.equal(fs.existsSync(linInstall.runtimeScript), true);
    const runtimeDir = path.dirname(linInstall.runtimeScript);
    assert.equal(fs.existsSync(path.join(runtimeDir, 'lib', 'unlock-manager.js')), true);
    assert.equal(fs.existsSync(path.join(runtimeDir, 'scripts', 'desktop-unlock.js')), true);

    const pathUnitText = fs.readFileSync(linInstall.pathUnitPath, 'utf8');
    assert.ok(pathUnitText.includes(`PathChanged=${geminiBin}`), pathUnitText);
    assert.ok(pathUnitText.includes('TriggerLimitIntervalSec=10s'), pathUnitText);

    // 2. Staged runtime executes cleanly outside the original repository directory
    const stagedStatus = spawnSync(
      process.execPath,
      [linInstall.runtimeScript, 'status', '--json'],
      { cwd: os.tmpdir(), encoding: 'utf8', env: { ...process.env, AG_LANG: 'en_US' } }
    );
    assert.equal(stagedStatus.status, 0, stagedStatus.stderr + stagedStatus.stdout);

    // 3. Self-stage guard: re-staging from inside the staged runtime itself must not delete itself
    const stagedManager = require(path.join(runtimeDir, 'lib', 'unlock-manager.js'));
    const selfStaged = stagedManager.stageManagedRuntime({ homeDir: tmp, xdgStateHome });
    assert.equal(path.resolve(selfStaged), path.resolve(linInstall.runtimeScript));
    assert.equal(fs.existsSync(linInstall.runtimeScript), true);

    // 4. Linux uninstall removes units and cleans up staged runtime
    const linUninstall = unlockManager.uninstallLinuxTimer({
      homeDir: tmp,
      xdgConfigHome,
      xdgStateHome,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });
    assert.equal(linUninstall.ok, true);
    assert.equal(fs.existsSync(runtimeDir), false);
    assert.equal(fs.existsSync(linInstall.pathUnitPath), false);

    // 5. macOS launchd WatchPaths + ThrottleInterval + uninstall cleanup
    const macInstall = unlockManager.installMacLaunchAgent({
      platform: 'darwin',
      homeDir: tmp,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });
    assert.equal(macInstall.ok, true);
    assert.equal(macInstall.triggerMode, 'watch-paths');
    const plistText = fs.readFileSync(macInstall.plistPath, 'utf8');
    assert.ok(plistText.includes('<key>WatchPaths</key>'), plistText);
    assert.ok(plistText.includes(`<string>${geminiBin}</string>`), plistText);
    assert.ok(plistText.includes('<key>ThrottleInterval</key>'), plistText);
    assert.equal(fs.existsSync(macInstall.runtimeScript), true);

    const macUninstall = unlockManager.uninstallMacLaunchAgent({
      platform: 'darwin',
      homeDir: tmp,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });
    assert.equal(macUninstall.ok, true);
    assert.equal(fs.existsSync(path.dirname(macInstall.runtimeScript)), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('manifest: createVerifiedBackup verification failure leaves no .orig/.tmp residue and retry succeeds', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-manifest-atomic-'));
  try {
    const backupDir = path.join(tmp, 'backups');
    const src = path.join(tmp, 'language_server');
    fs.writeFileSync(src, Buffer.from('verified-backup-payload'));
    const goodSha = sha256Buffer(fs.readFileSync(src));
    const badSha = 'deadbeef'.repeat(8);

    assert.throws(() => manifest.createVerifiedBackup(src, badSha, { backupDir }), /SHA-256/);
    const afterFail = fs.readdirSync(backupDir);
    assert.equal(afterFail.filter((f) => f.endsWith('.orig')).length, 0, afterFail.join(','));
    assert.equal(afterFail.filter((f) => f.includes('.tmp')).length, 0, afterFail.join(','));

    const dest = manifest.createVerifiedBackup(src, goodSha, { backupDir });
    assert.equal(fs.existsSync(dest), true);
    assert.equal(sha256Buffer(fs.readFileSync(dest)), goodSha);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('manifest: createVerifiedBackup success keeps <basename>.<sha12>.orig naming and byte-identical content', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-manifest-naming-'));
  try {
    const backupDir = path.join(tmp, 'backups');
    const src = path.join(tmp, 'agy');
    const payload = Buffer.from('naming-stable-payload');
    fs.writeFileSync(src, payload);
    const sha = sha256Buffer(payload);

    const dest = manifest.createVerifiedBackup(src, sha, { backupDir });
    assert.equal(path.basename(dest), `agy.${sha.slice(0, 12)}.orig`);
    assert.equal(Buffer.compare(fs.readFileSync(dest), payload), 0);

    // Idempotent second call reuses the verified backup.
    assert.equal(manifest.createVerifiedBackup(src, sha, { backupDir }), dest);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('manifest: corrupt JSON is quarantined byte-identically and never silently overwritten by an empty manifest', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-manifest-corrupt-'));
  try {
    const stateDir = path.join(tmp, 'state');
    const backupDir = path.join(stateDir, 'backups');
    fs.mkdirSync(backupDir, { recursive: true });
    const manifestPath = path.join(backupDir, 'manifest.json');
    const corruptRaw = '{"version":1,"entries":{"broken":';
    fs.writeFileSync(manifestPath, corruptRaw);

    // Read-only probe reports corruption without touching disk.
    const probe = manifest.tryLoadBackupManifest({ stateDir });
    assert.equal(probe.ok, false);
    assert.equal(probe.corrupt, true);
    assert.equal(fs.readFileSync(manifestPath, 'utf8'), corruptRaw);

    let thrown;
    try {
      manifest.recordManifestEntry(
        { targetPath: path.join(tmp, 't'), backupPath: path.join(tmp, 't.orig'), originalSha256: 'a'.repeat(64), patchedSha256: 'b'.repeat(64) },
        { stateDir }
      );
    } catch (err) {
      thrown = err;
    }
    assert.ok(thrown, 'recordManifestEntry must throw on corrupt manifest');
    assert.equal(thrown.code, 'MANIFEST_CORRUPT');
    assert.ok(thrown.quarantinePath && fs.existsSync(thrown.quarantinePath), thrown.quarantinePath);
    assert.equal(fs.readFileSync(thrown.quarantinePath, 'utf8'), corruptRaw);
    // The live manifest.json was not recreated as an empty manifest.
    assert.equal(fs.existsSync(manifestPath), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('manifest: missing manifest.json (ENOENT) initializes a fresh manifest and records first entry', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-manifest-enoent-'));
  try {
    const stateDir = path.join(tmp, 'nested-missing-state');
    assert.equal(manifest.loadBackupManifest({ stateDir }).entries && Object.keys(manifest.loadBackupManifest({ stateDir }).entries).length, 0);

    const target = path.join(tmp, 'fresh-target');
    manifest.recordManifestEntry(
      { targetPath: target, backupPath: `${target}.orig`, originalSha256: 'a'.repeat(64), patchedSha256: 'b'.repeat(64) },
      { stateDir }
    );
    const loaded = manifest.loadBackupManifest({ stateDir });
    assert.equal(Object.keys(loaded.entries).length, 1);
    assert.equal(loaded.entries[manifest.normalizeManifestKey(target, process.platform)].target_path, target);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('manifest: concurrent recordManifestEntry from multiple processes loses no updates and cleans locks', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-manifest-concurrent-'));
  try {
    const stateDir = path.join(tmp, 'state');
    const manifestJs = path.join(ROOT, 'lib', 'manifest.js');
    const workers = 6;
    const runWorker = (i) =>
      new Promise((resolve) => {
        const target = path.join(tmp, `target-${i}`);
        const script =
          `const m=require(${JSON.stringify(manifestJs)});` +
          `m.recordManifestEntry({targetPath:${JSON.stringify(target)},backupPath:${JSON.stringify(target + '.orig')},originalSha256:'a'.repeat(64),patchedSha256:'b'.repeat(64)},{stateDir:${JSON.stringify(stateDir)},platform:'linux'});`;
        const child = spawn(process.execPath, ['-e', script], { encoding: 'utf8' });
        child.on('close', (code) => resolve(code));
        child.on('error', () => resolve(-1));
      });
    const codes = await Promise.all(Array.from({ length: workers }, (_, i) => runWorker(i)));
    assert.deepEqual(codes, Array(workers).fill(0));

    const loaded = manifest.loadBackupManifest({ stateDir });
    assert.equal(Object.keys(loaded.entries).length, workers);
    assert.equal(fs.existsSync(manifest.getManifestLockPath({ stateDir })), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('manifest: stale lock is reclaimed within timeout and live lock times out without losing writes', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-manifest-lock-'));
  try {
    const stateDir = path.join(tmp, 'state');
    const backupDir = path.join(stateDir, 'backups');
    fs.mkdirSync(backupDir, { recursive: true });
    const lockPath = path.join(backupDir, 'manifest.json.lock');
    const target = path.join(tmp, 'lock-target');

    // Stale lock: old mtime + dead owner pid → reclaimed.
    fs.writeFileSync(lockPath, JSON.stringify({ pid: 999999, hostname: os.hostname(), created_at: '2000-01-01T00:00:00.000Z' }));
    const old = new Date(Date.now() - 60000);
    fs.utimesSync(lockPath, old, old);
    manifest.recordManifestEntry(
      { targetPath: target, backupPath: `${target}.orig`, originalSha256: 'a'.repeat(64), patchedSha256: 'b'.repeat(64) },
      { stateDir, lockStaleMs: 10000, lockTimeoutMs: 3000 }
    );
    assert.equal(Object.keys(manifest.loadBackupManifest({ stateDir }).entries).length, 1);
    assert.equal(fs.existsSync(lockPath), false);

    // Live lock (own pid, fresh) → times out with MANIFEST_LOCK_TIMEOUT, no silent write.
    fs.writeFileSync(lockPath, JSON.stringify({ pid: process.pid, hostname: os.hostname(), created_at: new Date().toISOString() }));
    const second = path.join(tmp, 'lock-target-2');
    assert.throws(
      () =>
        manifest.recordManifestEntry(
          { targetPath: second, backupPath: `${second}.orig`, originalSha256: 'a'.repeat(64), patchedSha256: 'b'.repeat(64) },
          { stateDir, lockStaleMs: 10000, lockTimeoutMs: 200 }
        ),
      (err) => err.code === 'MANIFEST_LOCK_TIMEOUT'
    );
    assert.equal(Object.keys(manifest.loadBackupManifest({ stateDir }).entries).length, 1);
    fs.unlinkSync(lockPath);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('restore: corrupt manifest.json returns a structured MANIFEST_CORRUPT error and --json output stays JSON', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-restore-corrupt-'));
  try {
    const stateDir = path.join(tmp, 'state');
    const manifestPath = manifest.getManifestPath({ stateDir });
    fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
    const corruptRaw = '{"version":1,"entries":{"broken":';
    fs.writeFileSync(manifestPath, corruptRaw);

    // Manager-level: a corrupt manifest is a recoverable error, never an uncaught throw.
    let res;
    assert.doesNotThrow(() => {
      res = unlockManager.runBatchRestore({ stateDir });
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'MANIFEST_CORRUPT');
    assert.equal(res.corrupt, true);
    assert.equal(res.manifestPath, manifestPath);
    assert.ok(res.error && res.error.length > 0);
    assert.deepEqual(res.results, []);
    assert.ok(res.quarantinePath && fs.existsSync(res.quarantinePath), res.quarantinePath);
    assert.equal(fs.readFileSync(res.quarantinePath, 'utf8'), corruptRaw);

    // CLI --json: stdout must remain a single JSON document (no stack trace / empty output).
    fs.writeFileSync(manifestPath, corruptRaw);
    const env = { ...process.env, AG_REGION_UNLOCK_STATE_DIR: stateDir, AG_NO_OPEN_BROWSER: '1' };
    const r = spawnSync(process.execPath, [path.join(ROOT, 'unlock.js'), 'restore', '--json'], {
      encoding: 'utf8',
      env,
    });
    assert.equal(r.status, 1, r.stderr);
    assert.equal(r.stderr.includes('ManifestCorruptError'), false, r.stderr);
    const payload = JSON.parse(r.stdout);
    assert.equal(payload.ok, false);
    assert.equal(payload.code, 'MANIFEST_CORRUPT');
    assert.equal(payload.corrupt, true);
    assert.ok(payload.error && payload.error.length > 0);
    assert.ok(payload.quarantinePath && fs.existsSync(payload.quarantinePath), payload.quarantinePath);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('patch: corrupt manifest.json aborts before writing the binary, leaving no patched-unrecorded target', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-patch-corrupt-'));
  try {
    const stateDir = path.join(tmp, 'state');
    const backupDir = path.join(stateDir, 'backups');
    const manifestPath = path.join(backupDir, 'manifest.json');
    fs.mkdirSync(backupDir, { recursive: true });
    const corruptRaw = '{"version":1,"entries":{"broken":';
    fs.writeFileSync(manifestPath, corruptRaw);

    const target = path.join(tmp, 'agy.exe');
    const fx = buildPe64Fixture({ arch: 'x86-64' });
    fs.writeFileSync(target, fx.buf);
    const originalSha = sha256Buffer(fx.buf);

    const env = {
      ...process.env,
      HOME: path.join(tmp, 'home'),
      AG_REGION_UNLOCK_STATE_DIR: stateDir,
      AG_NO_OPEN_BROWSER: '1',
    };
    const r = spawnSync(
      process.execPath,
      [path.join(ROOT, 'unlock.js'), 'patch', '--binary', target, '--json'],
      { encoding: 'utf8', env }
    );
    assert.equal(r.status, 1, r.stderr);
    assert.equal(r.stderr.includes('ManifestCorruptError'), false, r.stderr);

    const payload = JSON.parse(r.stdout);
    assert.equal(payload.ok, false);
    assert.equal(payload.code, 'MANIFEST_CORRUPT');
    assert.equal(payload.corrupt, true);
    assert.ok(payload.error && payload.error.length > 0);
    const failed = payload.results.filter((x) => !x.ok);
    assert.equal(failed.length, 1, JSON.stringify(payload.results));
    assert.equal(failed[0].status, 'manifest_corrupt');
    assert.equal(failed[0].code, 'MANIFEST_CORRUPT');

    // The preflight must abort BEFORE createVerifiedBackup/atomicWriteCliBinary:
    // the target stays byte-identical and never shows up as patched-but-unrecorded.
    assert.equal(sha256Buffer(fs.readFileSync(target)), originalSha);
    const backupFiles = fs.readdirSync(backupDir);
    assert.equal(backupFiles.filter((f) => f.endsWith('.orig')).length, 0, backupFiles.join(','));
    assert.equal(fs.existsSync(manifestPath), false);
    const quarantined = backupFiles.filter((f) => f.includes('.corrupt.'));
    assert.equal(quarantined.length, 1, backupFiles.join(','));
    assert.equal(fs.readFileSync(path.join(backupDir, quarantined[0]), 'utf8'), corruptRaw);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('patch: live manifest lock times out before any write (target zero-change, no .orig, typed top-level code)', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-patch-live-lock-'));
  try {
    const stateDir = path.join(tmp, 'state');
    const backupDir = path.join(stateDir, 'backups');
    fs.mkdirSync(backupDir, { recursive: true });
    const lockPath = path.join(backupDir, 'manifest.json.lock');
    // Live lock: fresh mtime + an alive owner pid (this process) → never stale.
    fs.writeFileSync(
      lockPath,
      JSON.stringify({ pid: process.pid, hostname: os.hostname(), created_at: new Date().toISOString() })
    );

    const target = path.join(tmp, 'agy.exe');
    const fx = buildPe64Fixture({ arch: 'x86-64' });
    fs.writeFileSync(target, fx.buf);
    const originalSha = sha256Buffer(fx.buf);

    let res;
    assert.doesNotThrow(() => {
      res = unlockManager.runBatchPatch({
        binaries: [target],
        stateDir,
        platform: 'linux',
        lockStaleMs: 10000,
        lockTimeoutMs: 300,
      });
    });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'MANIFEST_LOCK_TIMEOUT');
    assert.ok(res.error && res.error.length > 0);

    const failed = res.results.filter((x) => !x.ok);
    assert.equal(failed.length, 1, JSON.stringify(res.results));
    assert.equal(failed[0].status, 'manifest_lock_timeout');
    assert.equal(failed[0].code, 'MANIFEST_LOCK_TIMEOUT');

    // The lock must be taken BEFORE createVerifiedBackup / atomicWriteCliBinary:
    // a live lock timeout leaves the target byte-identical with no .orig backup.
    assert.equal(sha256Buffer(fs.readFileSync(target)), originalSha);
    assert.equal(fs.readdirSync(backupDir).filter((f) => f.endsWith('.orig')).length, 0);
    assert.equal(fs.existsSync(path.join(backupDir, 'manifest.json')), false);
    fs.unlinkSync(lockPath);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('restore: corrupt manifest with --include-desktop --json stays ok:false and exits 1', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-restore-desktop-corrupt-'));
  try {
    const stateDir = path.join(tmp, 'state');
    const manifestPath = manifest.getManifestPath({ stateDir });
    fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
    const corruptRaw = '{"version":1,"entries":{"broken":';
    fs.writeFileSync(manifestPath, corruptRaw);

    const r = spawnSync(
      process.execPath,
      [
        path.join(ROOT, 'unlock.js'),
        'restore',
        '--include-desktop',
        '--app',
        path.join(tmp, 'nonexistent-desktop-copy'),
        '--json',
      ],
      {
        encoding: 'utf8',
        env: {
          ...process.env,
          AG_REGION_UNLOCK_STATE_DIR: stateDir,
          AG_LANG: 'en_US',
          AG_NO_OPEN_BROWSER: '1',
        },
      }
    );
    assert.equal(r.status, 1, r.stdout + r.stderr);
    const payload = JSON.parse(r.stdout);
    assert.equal(payload.ok, false);
    assert.equal(payload.code, 'MANIFEST_CORRUPT');
    assert.equal(payload.corrupt, true);
    assert.ok(payload.error && payload.error.length > 0);
    assert.equal(payload.desktopCleanup.ok, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('patch: multiple in-place targets record every entry under the per-target manifest lock (no self-deadlock)', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-patch-multi-lock-'));
  try {
    const stateDir = path.join(tmp, 'state');
    const targets = [path.join(tmp, 'agy-a.exe'), path.join(tmp, 'agy-b.exe')];
    const fx = buildPe64Fixture({ arch: 'x86-64' });
    for (const t of targets) fs.writeFileSync(t, fx.buf);

    let res;
    assert.doesNotThrow(() => {
      res = unlockManager.runBatchPatch({ binaries: targets, stateDir, platform: 'linux' });
    });
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.results.filter((r) => r.status === 'patched').length, 2, JSON.stringify(res.results));

    const loaded = manifest.loadBackupManifest({ stateDir });
    assert.equal(Object.keys(loaded.entries).length, 2);
    for (const t of targets) {
      const key = manifest.normalizeManifestKey(t, 'linux');
      assert.ok(loaded.entries[key], `missing manifest entry for ${t}`);
    }
    assert.equal(fs.existsSync(manifest.getManifestLockPath({ stateDir })), false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('issue #13: collectScheduleWatchPaths reads array returned by discoverTargets for Linux .path and macOS WatchPaths', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-issue-13-watch-'));
  try {
    const localBin = path.join(tmp, '.local', 'bin');
    fs.mkdirSync(localBin, { recursive: true });

    // Linux / WSL2: only ~/.local/bin/agy.real exists (no ~/.gemini/bin or .antigravity-server/bin)
    const elfTarget = path.join(localBin, 'agy.real');
    fs.writeFileSync(elfTarget, buildElf64X64PieFixture().buf);
    fs.chmodSync(elfTarget, 0o755);

    const linuxPaths = unlockManager.collectScheduleWatchPaths({ platform: 'linux', homeDir: tmp });
    assert.ok(linuxPaths.includes(localBin), `expected ${localBin} in ${JSON.stringify(linuxPaths)}`);

    const xdgConfigHome = path.join(tmp, 'xdg-config');
    const xdgStateHome = path.join(tmp, 'xdg-state');
    const linInstall = unlockManager.installLinuxTimer({
      homeDir: tmp,
      xdgConfigHome,
      xdgStateHome,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });
    assert.equal(linInstall.ok, true);
    assert.equal(linInstall.triggerMode, 'path');
    assert.ok(linInstall.watchPaths.includes(localBin), JSON.stringify(linInstall.watchPaths));
    assert.ok(fs.readFileSync(linInstall.pathUnitPath, 'utf8').includes(`PathChanged=${localBin}`));
    unlockManager.uninstallLinuxTimer({
      homeDir: tmp,
      xdgConfigHome,
      xdgStateHome,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });

    // macOS: only ~/.local/bin/agy exists (no ~/.gemini/bin)
    fs.unlinkSync(elfTarget);
    const machoTarget = path.join(localBin, 'agy');
    fs.writeFileSync(machoTarget, buildMachOArm64Fixture().buf);
    fs.chmodSync(machoTarget, 0o755);

    const macPaths = unlockManager.collectScheduleWatchPaths({ platform: 'darwin', homeDir: tmp });
    assert.ok(macPaths.includes(localBin), `expected ${localBin} in ${JSON.stringify(macPaths)}`);

    const macInstall = unlockManager.installMacLaunchAgent({
      platform: 'darwin',
      homeDir: tmp,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });
    assert.equal(macInstall.ok, true);
    assert.equal(macInstall.triggerMode, 'watch-paths');
    assert.ok(macInstall.watchPaths.includes(localBin), JSON.stringify(macInstall.watchPaths));
    assert.ok(fs.readFileSync(macInstall.plistPath, 'utf8').includes(`<string>${localBin}</string>`));
    unlockManager.uninstallMacLaunchAgent({
      platform: 'darwin',
      homeDir: tmp,
      spawnSync: () => ({ status: 0, stdout: '', stderr: '' }),
    });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('issue #65: macOS .app restore re-sign must not pollute manifest original_sha256 (repeat restore, --force and legacy manifests)', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-issue-65-'));
  try {
    const fxMacho = buildMachOArm64Fixture();
    const macApp = path.join(tmp, 'ClonedResign.app');
    const macLs = path.join(macApp, 'Contents', 'Resources', 'bin', 'language_server');
    fs.mkdirSync(path.dirname(macLs), { recursive: true });
    fs.mkdirSync(path.join(macApp, 'Contents', 'MacOS'), { recursive: true });
    fs.writeFileSync(path.join(macApp, 'Contents', 'MacOS', 'Antigravity'), 'main', { mode: 0o755 });
    fs.writeFileSync(macLs, fxMacho.buf, { mode: 0o755 });

    const shaOfFile = (p) => sha256Buffer(fs.readFileSync(p));
    const pristineSha = shaOfFile(macLs);
    const stateDir = path.join(tmp, 'state');

    // Real `codesign` rewrites the Mach-O (appends an LC_CODE_SIGNATURE blob), so the bytes on
    // disk differ from the pristine `.orig` backup after every re-sign — the exact trigger of
    // issue #65. The mock reproduces that by appending a signature marker to signed binaries.
    const signCalls = [];
    const signMutatingSpawn = (cmd, args) => {
      if (cmd === 'codesign' && args.includes('--sign')) {
        const signTarget = args[args.length - 1];
        signCalls.push(signTarget);
        if (fs.existsSync(signTarget) && fs.statSync(signTarget).isFile()) {
          fs.writeFileSync(signTarget, Buffer.concat([fs.readFileSync(signTarget), Buffer.from('CSSLOT_SIGNATURE_SIM')]), {
            mode: 0o755,
          });
        }
      }
      return { status: 0, stdout: '', stderr: '' };
    };

    const manifestPath = manifest.getManifestPath({ stateDir });
    const readManifest = () => JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const writeManifest = (m) => fs.writeFileSync(manifestPath, JSON.stringify(m, null, 2) + '\n', 'utf8');
    const onlyEntry = () => {
      const m = readManifest();
      const keys = Object.keys(m.entries);
      assert.equal(keys.length, 1, `expected exactly one manifest entry, got ${JSON.stringify(keys)}`);
      return { key: keys[0], entry: m.entries[keys[0]], manifest: m };
    };

    const patchRes = unlockManager.runBatchPatch({
      platform: 'darwin',
      binaries: [macApp],
      stateDir,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(patchRes.ok, true, JSON.stringify(patchRes.results));

    const afterPatch = onlyEntry();
    const backupPath = afterPatch.entry.backup;
    assert.equal(afterPatch.entry.original_sha256, pristineSha, 'patch must record the pristine backup hash');
    assert.equal(shaOfFile(backupPath), pristineSha);
    assert.ok(backupPath.includes(`.${pristineSha.slice(0, 12)}.orig`), `backup name embeds sha12: ${backupPath}`);

    // 1. First restore: atomic write-back + codesign re-sign of the enclosing .app bundle
    signCalls.length = 0;
    const r1 = unlockManager.runBatchRestore({
      platform: 'darwin',
      binaries: [macApp],
      stateDir,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(r1.ok, true, JSON.stringify(r1.results));
    assert.equal(r1.results[0].changed, true);
    assert.equal(r1.results[0].signed, true);
    assert.ok(signCalls.some((t) => t === macApp), 'enclosing .app bundle re-signed after restore');

    const afterRestore1 = onlyEntry().entry;
    assert.equal(
      afterRestore1.original_sha256,
      pristineSha,
      'original_sha256 must stay equal to the .orig backup hash after re-signing'
    );
    assert.equal(shaOfFile(backupPath), afterRestore1.original_sha256, 'manifest original_sha256 matches backup bytes');
    assert.ok(afterRestore1.restored_at, 'restored_at is still recorded');
    assert.notEqual(
      shaOfFile(macLs),
      afterRestore1.original_sha256,
      'sanity: re-signing really changed the bytes on disk (issue #65 precondition)'
    );
    assert.equal(
      afterRestore1.restored_signed_sha256,
      shaOfFile(macLs),
      'post-sign hash is tracked in its own field'
    );

    // 2. Second restore without --force must be an idempotent success, not a SHA-256 failure
    signCalls.length = 0;
    const r2 = unlockManager.runBatchRestore({
      platform: 'darwin',
      binaries: [macApp],
      stateDir,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(r2.ok, true, JSON.stringify(r2.results));
    assert.equal(r2.results[0].error, undefined);
    assert.equal(r2.results[0].changed, false);
    assert.equal(r2.results[0].alreadyRestored, true);
    assert.equal(r2.results[0].signed, true);
    assert.equal(signCalls.length, 0, 'idempotent restore must not re-run codesign');
    assert.equal(onlyEntry().entry.original_sha256, pristineSha);

    // 3. Third restore with --force still succeeds and keeps the backup hash intact
    signCalls.length = 0;
    const r3 = unlockManager.runBatchRestore({
      platform: 'darwin',
      binaries: [macApp],
      stateDir,
      spawnSync: signMutatingSpawn,
      force: true,
    });
    assert.equal(r3.ok, true, JSON.stringify(r3.results));
    assert.equal(r3.results[0].changed, true);
    assert.equal(r3.results[0].signed, true);
    assert.ok(signCalls.length >= 1, '--force restore re-signs the bundle');
    assert.equal(onlyEntry().entry.original_sha256, pristineSha);

    // 4. Legacy manifest written by the buggy build: original_sha256 holds the post-sign disk
    //    hash while the .orig backup still holds pristine bytes. Restore must self-heal instead
    //    of failing forever with "Backup file SHA-256 verification failed".
    const signedDiskSha = shaOfFile(macLs);
    const legacy = readManifest();
    const legacyKey = Object.keys(legacy.entries)[0];
    legacy.entries[legacyKey] = {
      ...legacy.entries[legacyKey],
      original_sha256: signedDiskSha,
      restored_at: new Date().toISOString(),
    };
    delete legacy.entries[legacyKey].restored_signed_sha256;
    writeManifest(legacy);

    signCalls.length = 0;
    const r4 = unlockManager.runBatchRestore({
      platform: 'darwin',
      binaries: [macApp],
      stateDir,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(r4.ok, true, JSON.stringify(r4.results));
    assert.equal(r4.results[0].alreadyRestored, true);
    assert.equal(signCalls.length, 0);
    const healed = onlyEntry().entry;
    assert.equal(healed.original_sha256, pristineSha, 'legacy polluted manifest repaired back to the backup hash');
    assert.equal(healed.restored_signed_sha256, signedDiskSha, 'polluted value preserved as the post-sign hash');

    // 5. Legacy polluted manifest + externally modified target: the backup integrity check no
    //    longer masks the real reason, the manifest is repaired, and --force then restores.
    fs.writeFileSync(macLs, Buffer.concat([fs.readFileSync(macLs), Buffer.from('TAMPERED')]), { mode: 0o755 });
    const legacy2 = readManifest();
    const legacy2Key = Object.keys(legacy2.entries)[0];
    legacy2.entries[legacy2Key] = {
      ...legacy2.entries[legacy2Key],
      original_sha256: signedDiskSha,
      restored_at: new Date().toISOString(),
    };
    delete legacy2.entries[legacy2Key].restored_signed_sha256;
    writeManifest(legacy2);

    const r5 = unlockManager.runBatchRestore({
      platform: 'darwin',
      binaries: [macApp],
      stateDir,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(r5.ok, false);
    assert.ok(
      !/SHA-256/.test(String(r5.results[0].error || '')),
      `legacy entry must not fail on backup SHA-256: ${r5.results[0].error}`
    );
    const healed2 = onlyEntry().entry;
    assert.equal(healed2.original_sha256, pristineSha);
    assert.equal(healed2.restored_signed_sha256, signedDiskSha);

    const r6 = unlockManager.runBatchRestore({
      platform: 'darwin',
      binaries: [macApp],
      stateDir,
      spawnSync: signMutatingSpawn,
      force: true,
    });
    assert.equal(r6.ok, true, JSON.stringify(r6.results));
    assert.equal(r6.results[0].changed, true);
    assert.equal(r6.results[0].signed, true);
    assert.equal(onlyEntry().entry.original_sha256, pristineSha);

    // 6. A genuinely tampered backup hash (no restored_at, hash not embedded in the file name)
    //    must still be rejected — the repair path is narrowly scoped, not a blanket bypass.
    const corrupt = readManifest();
    const corruptKey = Object.keys(corrupt.entries)[0];
    corrupt.entries[corruptKey] = { ...corrupt.entries[corruptKey], original_sha256: 'f'.repeat(64) };
    delete corrupt.entries[corruptKey].restored_at;
    writeManifest(corrupt);

    const r7 = unlockManager.runBatchRestore({
      platform: 'darwin',
      binaries: [macApp],
      stateDir,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(r7.ok, false);
    assert.ok(/SHA-256/.test(String(r7.results[0].error || '')), `expected backup SHA-256 failure: ${r7.results[0].error}`);
    assert.equal(onlyEntry().entry.original_sha256, 'f'.repeat(64), 'unrelated mismatch must not be silently rewritten');

    // 7. Non-macOS path: no codesign, no post-sign field, repeat restore stays idempotent
    const plainBin = path.join(tmp, 'agy');
    fs.writeFileSync(plainBin, buildElf64X64PieFixture().buf, { mode: 0o755 });
    const plainState = path.join(tmp, 'plain-state');
    const plainPatch = unlockManager.runBatchPatch({
      platform: 'linux',
      binaries: [plainBin],
      stateDir: plainState,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(plainPatch.ok, true, JSON.stringify(plainPatch.results));
    const plainRestore1 = unlockManager.runBatchRestore({
      platform: 'linux',
      binaries: [plainBin],
      stateDir: plainState,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(plainRestore1.ok, true, JSON.stringify(plainRestore1.results));
    const plainManifest = JSON.parse(fs.readFileSync(manifest.getManifestPath({ stateDir: plainState }), 'utf8'));
    const plainEntry = plainManifest.entries[Object.keys(plainManifest.entries)[0]];
    assert.equal(plainEntry.restored_signed_sha256, undefined, 'unsigned path must not gain a post-sign field');
    assert.equal(plainEntry.original_sha256, shaOfFile(plainEntry.backup));

    const plainRestore2 = unlockManager.runBatchRestore({
      platform: 'linux',
      binaries: [plainBin],
      stateDir: plainState,
      spawnSync: signMutatingSpawn,
    });
    assert.equal(plainRestore2.ok, true, JSON.stringify(plainRestore2.results));
    assert.equal(plainRestore2.results[0].alreadyRestored, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
