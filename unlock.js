#!/usr/bin/env node
'use strict';
/**
 * Unified zero-dependency CLI for Antigravity multi-client region unlock:
 *   node unlock.js status [--json]
 *   node unlock.js desktop <--analyze|--apply> <ClonedApp|language_server[.exe]> [--json]
 *   node unlock.js cli [--analyze|--apply] [--binary <path>] [--strict] [--json]
 *   node unlock.js vscode [--analyze|--apply] [--binary <path>] [--json]
 *   node unlock.js pe <--analyze|--apply> <pe_binary.exe> [--json]
 *   node unlock.js elf <--analyze|--apply> <elf_binary> [--json]
 *   node unlock.js ssh-asar --src-asar <src> [--dest-asar <dest>] [--exe <ClonedAntigravity.exe>] [--json]
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

const desktopScript = require('./scripts/desktop-unlock');
const cliScript = require('./scripts/cli-unlock');
const vscodeScript = require('./scripts/vscode-unlock');
const elfUnlock = require('./lib/elf-unlock');
const peUnlock = require('./lib/pe-unlock');
const desktopUnlock = require('./lib/desktop-unlock');
const sshAsarUnlock = require('./lib/ssh-asar-unlock');

const DEFAULT_CLONED_MAC_APP = '/Applications/Antigravity-Unlocked.app';

function discoverLinuxHubServers(homeDir = os.homedir()) {
  const found = [];
  // Covers both Remote SSH (~/.antigravity-hub-server) and Windows 11 WSL2 (~/.antigravity-server)
  for (const dirName of ['.antigravity-hub-server', '.antigravity-server']) {
    const hubRoot = path.join(homeDir, dirName, 'bin');
    if (!fs.existsSync(hubRoot)) continue;
    for (const entry of fs.readdirSync(hubRoot).sort()) {
      for (const binName of [
        'language_server',
        'language_server_linux',
        'language_server_linux_x64',
        'language_server_linux_arm64',
      ]) {
        const candidate = path.join(hubRoot, entry, binName);
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          found.push(candidate);
        }
      }
    }
  }
  return found;
}

function runStatus(argv) {
  let jsonOut = false;
  for (const a of argv) {
    if (a === '--json') {
      jsonOut = true;
    } else if (a === '-h' || a === '--help') {
      console.log('Usage: node unlock.js status [--json]');
      return 0;
    } else {
      console.error(`未知参数: ${a}`);
      console.error('Usage: node unlock.js status [--json]');
      return 2;
    }
  }
  const homeDir = os.homedir();
  const defaultWinAppDir = desktopUnlock.getDefaultClonedWindowsAppDir({ homeDir });
  const defaultLinuxAppDir = desktopUnlock.getDefaultClonedLinuxAppDir({ homeDir });
  const report = {
    platform: process.platform,
    arch: process.arch,
    cli: cliScript.analyzeAgyCli(null, { homeDir }),
    vscode: vscodeScript.runVSCodeAntigravityRegionUnlock({ action: 'analyze', homeDir }),
    desktopClonedApp: null,
    linuxHubServers: [],
  };

  if (process.platform === 'darwin' && fs.existsSync(DEFAULT_CLONED_MAC_APP)) {
    report.desktopClonedApp = desktopUnlock.analyzeDesktopRegionUnlock(DEFAULT_CLONED_MAC_APP);
  } else if (process.platform === 'win32' && fs.existsSync(defaultWinAppDir)) {
    report.desktopClonedApp = desktopUnlock.analyzeDesktopRegionUnlock(defaultWinAppDir);
  } else if (process.platform === 'linux' && fs.existsSync(defaultLinuxAppDir)) {
    report.desktopClonedApp = desktopUnlock.analyzeDesktopRegionUnlock(defaultLinuxAppDir);
  }

  for (const hubBin of discoverLinuxHubServers(homeDir)) {
    report.linuxHubServers.push(elfUnlock.analyzeElfRegionUnlock(hubBin));
  }

  if (jsonOut) {
    console.log(JSON.stringify(report, null, 2));
    return 0;
  }

  console.log(`=== Antigravity Region Unlock Status (${report.platform} / ${report.arch}) ===`);
  console.log(
    `[agy CLI]       ${report.cli.found ? `${report.cli.status} (${report.cli.realPath})` : 'not_found'}`
  );
  console.log(
    `[VSCode agy]    ${report.vscode.found ? `${report.vscode.status} (${report.vscode.realPath})` : 'not_found'}`
  );
  if (process.platform === 'darwin') {
    console.log(
      `[Desktop Copy]  ${
        report.desktopClonedApp
          ? `${report.desktopClonedApp.status} (${report.desktopClonedApp.targetPath})`
          : `not_found (${DEFAULT_CLONED_MAC_APP})`
      }`
    );
  } else if (process.platform === 'win32') {
    console.log(
      `[Desktop Copy]  ${
        report.desktopClonedApp
          ? `${report.desktopClonedApp.status} (${report.desktopClonedApp.targetPath})`
          : `not_found (${defaultWinAppDir})`
      }`
    );
  } else if (process.platform === 'linux') {
    console.log(
      `[Desktop Copy]  ${
        report.desktopClonedApp
          ? `${report.desktopClonedApp.status} (${report.desktopClonedApp.targetPath})`
          : `not_found (${defaultLinuxAppDir})`
      }`
    );
  }
  if (report.linuxHubServers.length > 0) {
    for (const hub of report.linuxHubServers) {
      console.log(`[Hub Server]    ${hub.status} (${hub.targetPath})`);
    }
  } else if (process.platform === 'linux') {
    console.log('[Hub Server]    not_found (~/.antigravity-hub-server/bin/*/language_server)');
  }
  return 0;
}

function runPeCli(argv) {
  let mode = null;
  let target = null;
  let jsonOut = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--analyze') {
      mode = 'analyze';
      if (argv[i + 1] && !argv[i + 1].startsWith('--')) target = argv[++i];
    } else if (a === '--apply') {
      mode = 'apply';
      if (argv[i + 1] && !argv[i + 1].startsWith('--')) target = argv[++i];
    } else if (a === '--json') {
      jsonOut = true;
    } else if (a === '-h' || a === '--help') {
      console.log('Usage: node unlock.js pe <--analyze|--apply> <pe_binary.exe> [--json]');
      return 0;
    } else if (!a.startsWith('-') && !target) {
      target = a;
    } else {
      console.error(`未知参数: ${a}`);
      return 2;
    }
  }
  if (!mode || !target) {
    console.error('Usage: node unlock.js pe <--analyze|--apply> <pe_binary.exe> [--json]');
    return 2;
  }
  try {
    const res =
      mode === 'apply' ? peUnlock.patchPeBinaryFile(target) : peUnlock.analyzePeRegionUnlock(target);
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!res.ok) {
      console.error(res.error || res.region?.error || 'Windows PE 地区解锁失败');
    } else if (mode === 'analyze') {
      console.log(
        `[${res.status}] ${res.targetPath} (PE ${res.arch}, branchOffset=0x${res.branchOffset.toString(16)})`
      );
    } else {
      console.log(
        res.modified
          ? `patched: ${res.targetPath} (PE ${res.arch} @ 0x${res.branchOffset.toString(16)})`
          : `already patched: ${res.targetPath}`
      );
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    console.error(err.message || String(err));
    return 1;
  }
}

function runElfCli(argv) {
  let mode = null;
  let target = null;
  let jsonOut = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--analyze') {
      mode = 'analyze';
      if (argv[i + 1] && !argv[i + 1].startsWith('--')) target = argv[++i];
    } else if (a === '--apply') {
      mode = 'apply';
      if (argv[i + 1] && !argv[i + 1].startsWith('--')) target = argv[++i];
    } else if (a === '--json') {
      jsonOut = true;
    } else if (a === '-h' || a === '--help') {
      console.log('Usage: node unlock.js elf <--analyze|--apply> <elf_binary> [--json]');
      return 0;
    } else if (!a.startsWith('-') && !target) {
      target = a;
    } else {
      console.error(`未知参数: ${a}`);
      return 2;
    }
  }
  if (!mode || !target) {
    console.error('Usage: node unlock.js elf <--analyze|--apply> <elf_binary> [--json]');
    return 2;
  }
  try {
    const res =
      mode === 'apply' ? elfUnlock.patchElfBinaryFile(target) : elfUnlock.analyzeElfRegionUnlock(target);
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!res.ok) {
      console.error(res.error || res.region?.error || 'ELF 地区解锁失败');
    } else if (mode === 'analyze') {
      console.log(
        `[${res.status}] ${res.targetPath} (ELF64 ${res.arch}, branchOffset=0x${res.branchOffset.toString(16)})`
      );
    } else {
      console.log(
        res.modified
          ? `patched: ${res.targetPath} (ELF64 ${res.region.arch} @ 0x${res.region.branchOffset.toString(16)})`
          : `already patched: ${res.targetPath}`
      );
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    console.error(err.message || String(err));
    return 1;
  }
}

function readRequiredOptionValue(argv, idx, flagName) {
  const val = argv[idx + 1];
  if (!val || val.startsWith('--')) {
    throw new Error(`选项 ${flagName} 需要提供路径参数`);
  }
  return val;
}

function runSshAsarCli(argv) {
  let srcAsar = null;
  let destAsar = null;
  let exePath = null;
  let jsonOut = false;
  try {
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--src-asar') {
        srcAsar = readRequiredOptionValue(argv, i, '--src-asar');
        i++;
      } else if (a === '--dest-asar') {
        destAsar = readRequiredOptionValue(argv, i, '--dest-asar');
        i++;
      } else if (a === '--exe') {
        exePath = readRequiredOptionValue(argv, i, '--exe');
        i++;
      } else if (a === '--json') {
        jsonOut = true;
      } else if (a === '-h' || a === '--help') {
        console.log(
          'Usage: node unlock.js ssh-asar --src-asar <src_app.asar> [--dest-asar <dest_app.asar>] [--exe <ClonedAntigravity.exe>] [--json]'
        );
        return 0;
      } else {
        throw new Error(`未知参数: ${a}`);
      }
    }
  } catch (err) {
    console.error(err.message);
    console.error(
      'Usage: node unlock.js ssh-asar --src-asar <src_app.asar> [--dest-asar <dest_app.asar>] [--exe <ClonedAntigravity.exe>] [--json]'
    );
    return 2;
  }
  if (!srcAsar) {
    console.error(
      'Usage: node unlock.js ssh-asar --src-asar <src_app.asar> [--dest-asar <dest_app.asar>] [--exe <ClonedAntigravity.exe>] [--json]'
    );
    return 2;
  }
  try {
    const res = sshAsarUnlock.injectRemoteSshRegionIntoAsar({
      srcAsar,
      destAsar: destAsar || srcAsar,
      exePath,
    });
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      console.log(res.headerSha256);
    } else {
      console.error(res.error);
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    console.error(err.message || String(err));
    return 1;
  }
}

function printHelp() {
  console.log(`Antigravity Standalone Multi-Client Region Unlocker (Zero Dependencies)

Commands:
  node unlock.js status [--json]
      只读检测本机已安装各客户端（agy CLI / VSCode 扩展 / 桌面克隆版 / Linux & WSL Hub）的地区解锁状态

  node unlock.js desktop <--analyze|--apply> <ClonedApp|language_server[.exe]> [--json]
      检测或解锁 Windows 11 / macOS (.app) / Linux 桌面克隆目录或 language_server[.exe]

  node unlock.js cli [--analyze|--apply] [--binary <path>] [--strict] [--json]
      检测或解锁本机 agy CLI（支持 Windows 11 PE32+ x86-64/arm64、macOS Mach-O、Homebrew wrapper、Linux ELF64）

  node unlock.js vscode [--analyze|--apply] [--binary <path>] [--json]
      检测或解锁 Google Antigravity VSCode 扩展后端 (~/.gemini/bin/agy 或 %USERPROFILE%\\.gemini\\bin\\agy.exe)

  node unlock.js pe <--analyze|--apply> <pe_binary.exe> [--json]
      直接检测或修补任意 Windows 11 PE32+ (x86-64 / arm64) language_server.exe 或 agy.exe

  node unlock.js elf <--analyze|--apply> <elf_binary> [--json]
      直接检测或修补任意 Linux ELF64 (x86-64 / arm64, PIE / non-PIE) language_server 或 agy 二进制

  node unlock.js ssh-asar --src-asar <src_app.asar> [--dest-asar <dest_app.asar>] [--exe <Antigravity.exe>] [--json]
      可选：仅向桌面端副本 app.asar 的 dist/remote/bootstrapScript.js 注入远端 Linux 地区自动解锁钩子
`);
}

function main(argv = process.argv.slice(2)) {
  const sub = argv[0];
  if (!sub || sub === '-h' || sub === '--help' || sub === 'help') {
    printHelp();
    return 0;
  }
  const rest = argv.slice(1);
  if (sub === 'status') return runStatus(rest);
  if (sub === 'desktop') return desktopScript.runCli(rest);
  if (sub === 'cli') return cliScript.runCli(rest);
  if (sub === 'vscode') return vscodeScript.main(rest);
  if (sub === 'pe') return runPeCli(rest);
  if (sub === 'elf') return runElfCli(rest);
  if (sub === 'ssh-asar') return runSshAsarCli(rest);

  console.error(`未知子命令: ${sub}`);
  printHelp();
  return 2;
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = {
  main,
};
