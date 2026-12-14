#!/usr/bin/env node
'use strict';
/**
 * Unified zero-dependency Node.js CLI for Antigravity multi-client region unlock (Windows 11 / macOS / Linux & WSL2):
 *   node unlock.js unlock [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--dry-run] [--quiet] [--json]
 *   node unlock.js status [--binary <path>] [--glob <pattern>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--strict] [--json]
 *   node unlock.js patch [--dry-run] [--binary <path>] [--glob <pattern>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--out <path>] [--quiet] [--json]
 *   node unlock.js restore [--include-desktop] [--app <dir>] [--binary <path>] [--force] [--quiet] [--json]
 *   node unlock.js build-desktop [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--stage-only] [--no-overwrite] [--json]
 *   node unlock.js remove-desktop [--app <dir>] [--json]
 *   node unlock.js desktop <--analyze|--apply> <ClonedApp|language_server[.exe]> [--json]
 *   node unlock.js cli [--analyze|--apply] [--binary <path>] [--strict] [--json]
 *   node unlock.js vscode [--analyze|--apply] [--binary <path>] [--json]
 *   node unlock.js binary <--analyze|--apply> <binary_path> [--json]
 *   node unlock.js locate [<binary>|--cli|--vscode] [--binary <path>] [--json]
 *   node unlock.js ssh-asar --src-asar <src> [--dest-asar <dest>] [--exe <ClonedAntigravity.exe>] [--plist <Contents/Info.plist>] [--json]
 *   node unlock.js install-schedule [--interval-minutes <N>] | uninstall-schedule | schedule-status
 *   (Legacy aliases: pe | elf | macho, install-timer/uninstall-timer/timer-status, install-task/uninstall-task/task-status)
 */

const fs = require('fs');
const os = require('os');

const desktopScript = require('./scripts/desktop-unlock');
const cliScript = require('./scripts/cli-unlock');
const vscodeScript = require('./scripts/vscode-unlock');
const machoUnlock = require('./lib/macho-unlock');
const elfUnlock = require('./lib/elf-unlock');
const peUnlock = require('./lib/pe-unlock');
const desktopUnlock = require('./lib/desktop-unlock');
const sshAsarUnlock = require('./lib/ssh-asar-unlock');
const { getUnlockStateDir } = require('./lib/guards');
const { isChineseLocale, tr } = require('./lib/locale');
const { notifyPatchSuccess } = require('./lib/post-patch');
const { printDiagnosticBlock } = require('./lib/diagnostics');
const unlockManager = require('./lib/unlock-manager');
const manifest = require('./lib/manifest');

const { DEFAULT_CLONED_MAC_APP, discoverLinuxHubServers } = unlockManager;

function usagePrefix() {
  return tr('用法:', 'Usage:');
}

function readRequiredOptionValue(argv, idx, flagName) {
  const val = argv[idx + 1];
  if (!val || val.startsWith('--')) {
    throw new Error(tr(`选项 ${flagName} 需要提供参数值`, `Option ${flagName} requires a value`));
  }
  return val;
}

function parseTargetFilterFlags(argv, extraFlags = {}) {
  const opts = {
    binaries: [],
    globs: [],
    noCli: false,
    noVscode: false,
    noDesktop: false,
    noHub: false,
    json: false,
    quiet: false,
    help: false,
    strict: false,
    dryRun: false,
    force: false,
    skipCodesign: false,
    outPath: null,
    includeDesktop: false,
    appDir: null,
  };
  let hasFilterFlag = false;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') {
      opts.json = true;
    } else if (a === '--quiet' || a === '-q') {
      opts.quiet = true;
    } else if (a === '-h' || a === '--help') {
      opts.help = true;
    } else if (a === '--binary') {
      opts.binaries.push(readRequiredOptionValue(argv, i, '--binary'));
      hasFilterFlag = true;
      i++;
    } else if (a === '--glob') {
      opts.globs.push(readRequiredOptionValue(argv, i, '--glob'));
      hasFilterFlag = true;
      i++;
    } else if (a === '--no-cli') {
      opts.noCli = true;
      hasFilterFlag = true;
    } else if (a === '--no-vscode') {
      opts.noVscode = true;
      hasFilterFlag = true;
    } else if (a === '--no-desktop') {
      opts.noDesktop = true;
      hasFilterFlag = true;
    } else if (a === '--no-hub') {
      opts.noHub = true;
      hasFilterFlag = true;
    } else if (extraFlags.allowStrict && a === '--strict') {
      opts.strict = true;
    } else if (extraFlags.allowDryRun && a === '--dry-run') {
      opts.dryRun = true;
    } else if (extraFlags.allowForce && a === '--force') {
      opts.force = true;
    } else if (extraFlags.allowSkipCodesign && a === '--skip-codesign') {
      opts.skipCodesign = true;
    } else if (extraFlags.allowOut && a === '--out') {
      opts.outPath = readRequiredOptionValue(argv, i, '--out');
      i++;
    } else if (extraFlags.allowIncludeDesktop && a === '--include-desktop') {
      opts.includeDesktop = true;
    } else if (extraFlags.allowIncludeDesktop && a === '--app') {
      opts.appDir = readRequiredOptionValue(argv, i, '--app');
      opts.includeDesktop = true;
      i++;
    } else {
      throw new Error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
    }
  }

  opts.hasFilterFlag = hasFilterFlag;
  return opts;
}

function evaluateDefaultStatusStrict(report) {
  const discoveredStatuses = [];
  if (report.cli && report.cli.found) {
    discoveredStatuses.push(report.cli.status);
  }
  if (report.vscode && report.vscode.found) {
    discoveredStatuses.push(report.vscode.status);
  } else if (report.standaloneIde) {
    discoveredStatuses.push(report.standaloneIde.backendStatus || 'not_downloaded');
  }
  if (report.desktopClonedApp) {
    discoveredStatuses.push(report.desktopClonedApp.status);
  }
  if (Array.isArray(report.linuxHubServers)) {
    for (const hub of report.linuxHubServers) {
      discoveredStatuses.push(hub.status);
    }
  }
  return discoveredStatuses.length > 0 && discoveredStatuses.every((st) => st === 'patched');
}

function runStatus(argv) {
  const usage = `${usagePrefix()} node unlock.js status [--binary <path>] [--glob <pattern>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--strict] [--json]`;
  let opts;
  try {
    opts = parseTargetFilterFlags(argv, { allowStrict: true });
  } catch (err) {
    console.error(err.message);
    console.error(usage);
    return 2;
  }

  if (opts.help) {
    console.log(usage);
    return 0;
  }

  const manifestCheck = manifest.tryLoadBackupManifest(opts);
  const manifestWarning = manifestCheck.corrupt
    ? tr(
        `⚠️ 备份清单已损坏，restore 可能不可用；请检查 ${manifest.getManifestPath(opts)}（status 不会自动覆写）`,
        `⚠️ Backup manifest is corrupt; restore may be unavailable. Inspect ${manifest.getManifestPath(opts)} (status will not overwrite it)`
      )
    : null;

  if (opts.hasFilterFlag) {
    const inspected = unlockManager.inspectDiscoveredTargets(opts);
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, ...inspected, manifestWarning }, null, 2));
    } else if (!opts.quiet) {
      if (manifestWarning) console.log(manifestWarning);
      console.log(`antigravity-unlock v${unlockManager.TOOL_VERSION}  state=${inspected.stateDir}`);
      if (inspected.targets.length === 0) {
        console.log(
          tr(
            '未发现匹配的客户端二进制目标；可通过 --binary 或 --glob 指定路径。',
            'No matching client binary targets found; use --binary or --glob to specify paths.'
          )
        );
      }
      for (const entry of inspected.targets) {
        const meta = `${entry.format || '?'} ${entry.arch || '?'}`;
        const status = entry.status || (entry.exists ? 'error' : 'missing');
        console.log(`[${entry.kind}] ${entry.path}`);
        let line = `  ${meta}  ${status}`;
        if (entry.sha256) line += `  sha256=${entry.sha256.slice(0, 12)}`;
        if (entry.analysis && entry.analysis.allowedTiersCount !== undefined) {
          line += `  allowedTiers=${entry.analysis.allowedTiersCount}`;
        }
        if (entry.runningPids && entry.runningPids.length > 0) {
          line += `  running=${entry.runningPids.join(',')}`;
        }
        console.log(line);
        if (entry.error && status !== 'unpatched' && status !== 'patched') {
          console.log(tr(`  原因: ${entry.error}`, `  reason: ${entry.error}`));
          printDiagnosticBlock(entry, { command: 'status', client: entry.kind, json: opts.json, quiet: opts.quiet });
        }
      }
    }
    const { summary, targets } = inspected;
    if (opts.binaries.length > 0 || opts.globs.length > 0) {
      return targets.length > 0 && summary.failed === 0 && (!opts.strict || summary.unpatched === 0) ? 0 : 1;
    }
    return opts.strict ? (targets.length > 0 && summary.failed === 0 && summary.unpatched === 0 ? 0 : 1) : 0;
  }

  const homeDir = os.homedir();
  const defaultWinAppDir = desktopUnlock.getDefaultClonedWindowsAppDir({ homeDir });
  const defaultLinuxAppDir = desktopUnlock.getDefaultClonedLinuxAppDir({ homeDir });
  const vscodeReport = vscodeScript.runVSCodeAntigravityRegionUnlock({ action: 'analyze', homeDir });
  const standaloneIdeDir = unlockManager.detectStandaloneIdeWithoutBundledLs({ homeDir });
  const standaloneIde = standaloneIdeDir
    ? {
        installDir: standaloneIdeDir,
        mode: 'shared_agy_backend',
        sharedBackendPath: vscodeScript.getVSCodeAgyBinaryPath({ homeDir }),
        backendStatus: vscodeReport.found ? vscodeReport.status : 'not_downloaded',
      }
    : null;
  const report = {
    platform: process.platform,
    arch: process.arch,
    stateDir: getUnlockStateDir({ ensureDir: false }),
    cli: cliScript.analyzeAgyCli(null, { homeDir }),
    vscode: vscodeReport,
    standaloneIde,
    desktopClonedApp: null,
    linuxHubServers: [],
    runningPids: {},
    manifestWarning,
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

  const realCandidates = [];
  if (report.cli.found && report.cli.realPath) realCandidates.push(report.cli.realPath);
  if (report.vscode.found && report.vscode.realPath) realCandidates.push(report.vscode.realPath);
  if (report.desktopClonedApp && report.desktopClonedApp.targetPath) {
    realCandidates.push(report.desktopClonedApp.targetPath);
  }
  for (const hub of report.linuxHubServers) {
    if (hub.targetPath) realCandidates.push(hub.targetPath);
  }
  report.runningPids = unlockManager.detectRunningPids(realCandidates);

  const strictExitCode = opts.strict ? (evaluateDefaultStatusStrict(report) ? 0 : 1) : 0;

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
    return strictExitCode;
  }

  const fmtPidSuffix = (p) => {
    const pids = p && report.runningPids[p];
    return pids && pids.length > 0
      ? tr(` [运行中 PID: ${pids.join(',')}]`, ` [running PID: ${pids.join(',')}]`)
      : '';
  };

  if (!opts.quiet) {
    if (manifestWarning) console.log(manifestWarning);
    console.log(
      tr(
        `=== Antigravity 地区解锁状态 (${report.platform} / ${report.arch}) ===`,
        `=== Antigravity Region Unlock Status (${report.platform} / ${report.arch}) ===`
      )
    );
    console.log(
      `[agy CLI]       ${
        report.cli.found
          ? `${report.cli.status} (${report.cli.realPath})${fmtPidSuffix(report.cli.realPath)}`
          : 'not_found'
      }`
    );
    console.log(
      `[VSCode agy]    ${
        report.vscode.found
          ? `${report.vscode.status} (${report.vscode.realPath})${fmtPidSuffix(report.vscode.realPath)}`
          : 'not_found'
      }`
    );
    if (report.standaloneIde) {
      console.log(
        `[Standalone IDE] ${report.standaloneIde.backendStatus} (${report.standaloneIde.installDir} -> ${report.standaloneIde.sharedBackendPath})`
      );
    }
    if (process.platform === 'darwin') {
      console.log(
        `[Desktop Copy]  ${
          report.desktopClonedApp
            ? `${report.desktopClonedApp.status} (${report.desktopClonedApp.targetPath})${fmtPidSuffix(report.desktopClonedApp.targetPath)}`
            : `not_found (${DEFAULT_CLONED_MAC_APP})`
        }`
      );
    } else if (process.platform === 'win32') {
      console.log(
        `[Desktop Copy]  ${
          report.desktopClonedApp
            ? `${report.desktopClonedApp.status} (${report.desktopClonedApp.targetPath})${fmtPidSuffix(report.desktopClonedApp.targetPath)}`
            : `not_found (${defaultWinAppDir})`
        }`
      );
    } else if (process.platform === 'linux') {
      console.log(
        `[Desktop Copy]  ${
          report.desktopClonedApp
            ? `${report.desktopClonedApp.status} (${report.desktopClonedApp.targetPath})${fmtPidSuffix(report.desktopClonedApp.targetPath)}`
            : `not_found (${defaultLinuxAppDir})`
        }`
      );
    }
    if (report.linuxHubServers.length > 0) {
      for (const hub of report.linuxHubServers) {
        console.log(
          `[Hub Server]    ${hub.status} (${hub.targetPath})${fmtPidSuffix(hub.targetPath)}`
        );
      }
    } else if (process.platform === 'linux') {
      console.log('[Hub Server]    not_found (~/.antigravity-{hub-server,server}/bin/*/language_server)');
    }
    const isCompatFailure = (item) =>
      item && item.status && item.status !== 'patched' && item.status !== 'unpatched' && item.status !== 'not_found';
    if (report.cli && report.cli.found && isCompatFailure(report.cli)) {
      printDiagnosticBlock(report.cli, { command: 'status', client: 'agy-cli', json: opts.json, quiet: opts.quiet });
    }
    if (report.vscode && report.vscode.found && isCompatFailure(report.vscode)) {
      printDiagnosticBlock(report.vscode, { command: 'status', client: 'vscode-agy', json: opts.json, quiet: opts.quiet });
    }
    if (report.desktopClonedApp && isCompatFailure(report.desktopClonedApp)) {
      printDiagnosticBlock(report.desktopClonedApp, { command: 'status', client: 'desktop', json: opts.json, quiet: opts.quiet });
    }
    for (const hub of report.linuxHubServers) {
      if (isCompatFailure(hub)) {
        printDiagnosticBlock(hub, { command: 'status', client: 'hub-server', json: opts.json, quiet: opts.quiet });
      }
    }
  }
  return strictExitCode;
}

function runPatchCli(argv) {
  const usage = `${usagePrefix()} node unlock.js patch [--dry-run] [--binary <path>] [--glob <pattern>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--out <path>] [--quiet] [--json]`;
  let opts;
  try {
    opts = parseTargetFilterFlags(argv, {
      allowDryRun: true,
      allowOut: true,
      allowSkipCodesign: true,
    });
  } catch (err) {
    console.error(err.message);
    console.error(usage);
    return 2;
  }

  if (opts.help) {
    console.log(usage);
    return 0;
  }

  const res = unlockManager.runBatchPatch(opts);
  const quiet = opts.quiet || opts.json;

  if (opts.json) {
    console.log(JSON.stringify(res, null, 2));
    return res.ok ? 0 : 1;
  }

  if (res.error) {
    console.error(res.error);
    return 1;
  }

  if (res.results.length === 0 && !quiet) {
    console.log(
      tr(
        '未发现可处理的客户端二进制目标（可通过 --binary 或 --glob 指定路径）。',
        'No client binary targets found to patch (use --binary or --glob to specify paths).'
      )
    );
  }

  for (const r of res.results) {
    if (!r.ok) {
      console.error(`[failed]  ${r.path}  ${r.error || r.status}`);
      printDiagnosticBlock(r, { command: opts.dryRun ? 'patch --dry-run' : 'patch', client: r.kind, json: opts.json, quiet: opts.quiet });
    } else if (r.status === 'would_patch') {
      if (!quiet) {
        console.log(
          `[dry-run] ${r.path}  ${r.currentBytes} -> ${r.patchedBytes} @ 0x${r.branchOffset.toString(16)}`
        );
      }
    } else if (!r.changed) {
      if (!quiet) {
        console.log(
          tr(
            `[skip]    ${r.path} 已处于地区解锁状态`,
            `[skip]    ${r.path} is already region-unlocked`
          )
        );
      }
    } else if (!quiet) {
      if (r.outputPath) {
        console.log(`[patched] ${r.path} -> ${r.outputPath}`);
      } else {
        console.log(
          tr(
            `[patched] ${r.path}  备份=${r.backup}`,
            `[patched] ${r.path}  backup=${r.backup}`
          )
        );
      }
    }
  }

  const pidEntries = Object.entries(res.runningPids || {});
  if (pidEntries.length > 0 && !quiet) {
    console.log(
      tr(
        '\n提示: 以下目标仍在运行旧进程，重启 agy / VSCode / 重连 SSH 或 WSL2 后补丁生效：',
        '\nNote: The following targets still have running processes; restart agy / VSCode or reconnect SSH / WSL2 to apply:'
      )
    );
    for (const [real, pids] of pidEntries) {
      console.log(`  PID ${pids.join(',')}  ${real}`);
    }
  }

  if (res.ok && !opts.dryRun && res.results.some((r) => r.ok && r.status === 'patched')) {
    notifyPatchSuccess({ quiet, json: opts.json });
  }

  return res.ok ? 0 : 1;
}

function runRestoreCli(argv) {
  const usage = `${usagePrefix()} node unlock.js restore [--include-desktop] [--app <dir>] [--binary <path>] [--force] [--quiet] [--json]`;
  let opts;
  try {
    opts = parseTargetFilterFlags(argv, { allowForce: true, allowSkipCodesign: true, allowIncludeDesktop: true });
  } catch (err) {
    console.error(err.message);
    console.error(usage);
    return 2;
  }

  if (opts.help) {
    console.log(usage);
    return 0;
  }

  // `--json` must always emit one JSON document: convert an unexpected restore
  // failure into a structured payload instead of letting it crash with a stack.
  let res;
  try {
    res = unlockManager.runBatchRestore(opts);
  } catch (err) {
    res = {
      ok: false,
      code: (err && err.code) || 'RESTORE_FAILED',
      ...(err && err.code === 'MANIFEST_CORRUPT' ? { corrupt: true } : {}),
      error: (err && err.message) || String(err),
      manifestPath: manifest.getManifestPath(opts),
      ...(err && err.quarantinePath ? { quarantinePath: err.quarantinePath } : {}),
      results: [],
    };
  }
  let desktopCleanup = null;
  if (opts.includeDesktop) {
    try {
      desktopCleanup = unlockManager.removeIsolatedDesktopCopy({ appDir: opts.appDir });
    } catch (err) {
      desktopCleanup = { ok: false, error: err.message || String(err) };
    }
  }
  const quiet = opts.quiet || opts.json;
  // A restore-level structured failure (corrupt/locked manifest → `code` set,
  // `results: []`) must never be masked by a successful desktop cleanup: the
  // JSON `ok` flag and the exit code have to agree with `code`/`corrupt`.
  // The legacy "no backup records + desktop copy cleaned" success path (no
  // `code`, no corruption flag) keeps returning success.
  const structuredRestoreFailure = Boolean(res.code || res.corrupt);
  const emptyRecordsSucceeded =
    !structuredRestoreFailure &&
    !res.ok &&
    res.results.length === 0 &&
    Boolean(desktopCleanup && desktopCleanup.ok);
  const combinedOk =
    (res.ok || emptyRecordsSucceeded) && (!desktopCleanup || desktopCleanup.ok);

  if (opts.json) {
    const payload = desktopCleanup
      ? { ...res, ok: combinedOk, ...(combinedOk ? { error: null } : {}), desktopCleanup }
      : res;
    console.log(JSON.stringify(payload, null, 2));
    return combinedOk ? 0 : 1;
  }

  if (res.results.length === 0 && !desktopCleanup) {
    if (!quiet) {
      console.log(res.error || tr('没有可还原的备份记录。', 'No backup records available to restore.'));
    }
    return 1;
  }

  for (const r of res.results) {
    if (!r.ok) {
      console.error(`[failed]   ${r.path}  ${r.error}`);
      printDiagnosticBlock(r, { command: 'restore', client: r.kind, json: opts.json, quiet: opts.quiet });
    } else if (!quiet) {
      if (r.alreadyRestored) {
        console.log(
          tr(
            `[skip]     ${r.path} 已处于原始未修补状态`,
            `[skip]     ${r.path} is already restored to original state`
          )
        );
      } else {
        console.log(`[restored] ${r.path} <- ${r.backup}`);
      }
    }
  }

  if (desktopCleanup) {
    if (!desktopCleanup.ok) {
      console.error(`[failed]   ${desktopCleanup.error}`);
      printDiagnosticBlock(desktopCleanup, { command: 'restore --include-desktop', client: 'desktop', targetPath: opts.appDir, json: opts.json, quiet: opts.quiet });
    } else if (!quiet) {
      if (desktopCleanup.removedApp) {
        console.log(tr(`[removed]  ${desktopCleanup.removedApp}`, `[removed]  ${desktopCleanup.removedApp}`));
      }
      if (desktopCleanup.removedShortcut) {
        console.log(tr(`[removed]  ${desktopCleanup.removedShortcut}`, `[removed]  ${desktopCleanup.removedShortcut}`));
      }
      if (!desktopCleanup.existed) {
        console.log(tr(`[skip]     未发现桌面端独立副本: ${desktopCleanup.appDir}`, `[skip]     No isolated desktop copy found: ${desktopCleanup.appDir}`));
      }
    }
  }

  return combinedOk ? 0 : 1;
}

function runBuildDesktopCli(argv) {
  const opts = {
    srcDir: null,
    appDir: null,
    withRemoteSsh: false,
    createShortcut: false,
    signIdentity: '-',
    selfSign: false,
    certThumbprint: null,
    stageOnly: false,
    noOverwrite: false,
    skipCodesign: false,
    json: false,
    help: false,
  };

  try {
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--from') {
        opts.srcDir = readRequiredOptionValue(argv, i, '--from');
        i++;
      } else if (a === '--app') {
        opts.appDir = readRequiredOptionValue(argv, i, '--app');
        i++;
      } else if (a === '--with-remote-ssh') {
        opts.withRemoteSsh = true;
      } else if (a === '--create-shortcut') {
        opts.createShortcut = true;
      } else if (a === '--sign-identity') {
        opts.signIdentity = readRequiredOptionValue(argv, i, '--sign-identity');
        i++;
      } else if (a === '--self-sign') {
        opts.selfSign = true;
      } else if (a === '--cert-thumbprint') {
        opts.certThumbprint = readRequiredOptionValue(argv, i, '--cert-thumbprint');
        i++;
      } else if (a === '--stage-only') {
        opts.stageOnly = true;
      } else if (a === '--no-overwrite') {
        opts.noOverwrite = true;
      } else if (a === '--skip-codesign') {
        opts.skipCodesign = true;
      } else if (a === '--json') {
        opts.json = true;
      } else if (a === '-h' || a === '--help') {
        opts.help = true;
      } else {
        throw new Error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      }
    }
  } catch (err) {
    console.error(err.message);
    console.error(
      `${usagePrefix()} node unlock.js build-desktop [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--stage-only] [--no-overwrite] [--json]`
    );
    return 2;
  }

  if (opts.help) {
    console.log(
      `${usagePrefix()} node unlock.js build-desktop [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--stage-only] [--no-overwrite] [--json]`
    );
    return 0;
  }

  try {
    const res = unlockManager.runBuildDesktop(opts);
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.mode === 'shared_agy_backend') {
      console.log(`[ide-agy] ${res.backend_binary} (${res.format} ${res.arch})  status=${res.status}`);
      console.log(
        tr(
          `  独立版 IDE 目录:    ${res.source_dir}（v2.6+ 共享 ~/.gemini/bin/agy 后端，无需克隆壳层，可直接启动原版 Antigravity IDE）`,
          `  standalone IDE dir: ${res.source_dir} (v2.6+ shares ~/.gemini/bin/agy backend; no app clone required, launch Antigravity IDE directly)`
        )
      );
      if (res.backup) {
        console.log(tr(`  备份文件:           ${res.backup}`, `  backup:             ${res.backup}`));
      }
    } else {
      console.log(`[built]   ${res.app_dir}`);
      console.log(
        tr(
          `  只读源目录:         ${res.source_dir}`,
          `  source (read-only): ${res.source_dir}`
        )
      );
      console.log(
        tr(
          `  已修补服务二进制:   ${res.language_server} (${res.format} ${res.arch})`,
          `  patched LS:         ${res.language_server} (${res.format} ${res.arch})`
        )
      );
      if (res.asar_header_sha256) {
        console.log(`  app.asar SHA-256:   ${res.asar_header_sha256}`);
      }
      if (res.desktop_entry) {
        console.log(
          tr(
            `  桌面快捷方式:       ${res.desktop_entry}`,
            `  shortcut:           ${res.desktop_entry}`
          )
        );
      }
    }
    if (!opts.stageOnly) {
      notifyPatchSuccess({ json: opts.json });
    }
    return 0;
  } catch (err) {
    if (opts.json) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: 'build-desktop', client: 'desktop', targetPath: opts.srcDir || opts.appDir, json: opts.json });
    }
    return 1;
  }
}

function runLocateCli(argv) {
  const usage = `${usagePrefix()} node unlock.js locate [<binary>|--cli|--vscode] [--binary <path>] [--json]`;
  let target = null;
  let useCli = false;
  let useVscode = false;
  let jsonOut = false;

  try {
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--binary') {
        target = readRequiredOptionValue(argv, i, '--binary');
        i++;
      } else if (a === '--cli') {
        useCli = true;
      } else if (a === '--vscode') {
        useVscode = true;
      } else if (a === '--json') {
        jsonOut = true;
      } else if (a === '-h' || a === '--help') {
        console.log(usage);
        return 0;
      } else if (!a.startsWith('-') && !target) {
        target = a;
      } else {
        throw new Error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      }
    }
  } catch (err) {
    console.error(err.message);
    console.error(usage);
    return 2;
  }

  if (target && useVscode) {
    console.error(tr('不能同时指定 --binary 与 --vscode', 'Cannot specify both --binary and --vscode'));
    return 2;
  }

  let resolvedTarget = target;
  if (!resolvedTarget) {
    if (useVscode) {
      resolvedTarget = vscodeScript.getVSCodeAgyBinaryPath();
    } else {
      const det = cliScript.detectAgyCliBinary();
      resolvedTarget = det.found ? det.realPath : null;
      if (!resolvedTarget && useCli) {
        console.error(tr('未检测到本机 agy CLI 二进制', 'Local agy CLI binary not detected'));
        return 1;
      }
    }
  }

  if (!resolvedTarget) {
    console.error(
      tr(
        '未检测到默认 agy CLI 二进制，请通过 --binary <path> 或 --vscode 指定目标',
        'Default agy CLI binary not detected; specify a target via --binary <path> or --vscode'
      )
    );
    return 1;
  }

  const info = unlockManager.locateBinarySymbols(resolvedTarget);
  if (jsonOut) {
    console.log(JSON.stringify(info, null, 2));
    return info.ok ? 0 : 1;
  }
  if (!info.ok) {
    console.error(info.error);
    printDiagnosticBlock(info, { command: 'locate', targetPath: resolvedTarget, json: jsonOut });
    return 1;
  }

  console.log(`[i] ${info.targetPath}`);
  console.log(
    `[i] format=${info.format} arch=${info.arch} go_text_va=0x${info.goTextVA.toString(16)} go_text_off=0x${info.goTextOff.toString(16)} (${info.goTextSource}) symbols=${info.totalSymbols}`
  );
  const syms = Object.entries(info.symbols);
  if (syms.length === 0) {
    console.log(`[i] ${ peUnlock.TARGET_REGION_FUNCS.join(' / ') } -> MISSING`);
  } else {
    for (const [suf, fn] of syms) {
      console.log(
        `[i] ${suf} (${fn.name}) -> va=0x${fn.fnVA.toString(16)} off=0x${fn.fnStart.toString(16)} len=0x${fn.size.toString(16)}`
      );
    }
  }
  if (info.region && info.region.ok) {
    console.log(
      `[i] regionBranch -> status=${info.region.status} branchOffset=0x${info.region.branchOffset.toString(16)}`
    );
  } else if (info.region && !info.region.ok) {
    console.log(`[i] regionBranch -> status=${info.region.status || 'error'} code=${info.region.code || 'UNKNOWN'}`);
    printDiagnosticBlock(info, { command: 'locate', targetPath: resolvedTarget, json: jsonOut });
  }
  return 0;
}

function runPeCli(argv) {
  const usage = `${usagePrefix()} node unlock.js pe <--analyze|--apply> <pe_binary.exe> [--json]`;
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
      console.log(usage);
      return 0;
    } else if (!a.startsWith('-') && !target) {
      target = a;
    } else {
      console.error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      return 2;
    }
  }
  if (!mode || !target) {
    console.error(usage);
    return 2;
  }
  try {
    const res =
      mode === 'apply' ? peUnlock.patchPeBinaryFile(target) : peUnlock.analyzePeRegionUnlock(target);
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!res.ok) {
      console.error(res.error || res.region?.error || tr('Windows PE 地区解锁失败', 'Windows PE region unlock failed'));
      printDiagnosticBlock(res, { command: `pe --${mode}`, client: 'pe', targetPath: target, json: jsonOut });
    } else if (mode === 'analyze') {
      console.log(
        `[${res.status}] ${res.targetPath} (PE ${res.arch}, branchOffset=0x${res.branchOffset.toString(16)})`
      );
    } else {
      console.log(
        res.modified
          ? tr(
              `已修补: ${res.targetPath} (PE ${res.arch} @ 0x${res.branchOffset.toString(16)})`,
              `patched: ${res.targetPath} (PE ${res.arch} @ 0x${res.branchOffset.toString(16)})`
            )
          : tr(`已处于地区解锁状态: ${res.targetPath}`, `already patched: ${res.targetPath}`)
      );
    }
    if (mode === 'apply' && res.ok) {
      notifyPatchSuccess({ json: jsonOut });
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: `pe --${mode}`, client: 'pe', targetPath: target, json: jsonOut });
    }
    return 1;
  }
}

function runElfCli(argv) {
  const usage = `${usagePrefix()} node unlock.js elf <--analyze|--apply> <elf_binary> [--json]`;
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
      console.log(usage);
      return 0;
    } else if (!a.startsWith('-') && !target) {
      target = a;
    } else {
      console.error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      return 2;
    }
  }
  if (!mode || !target) {
    console.error(usage);
    return 2;
  }
  try {
    const res =
      mode === 'apply' ? elfUnlock.patchElfBinaryFile(target) : elfUnlock.analyzeElfRegionUnlock(target);
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!res.ok) {
      console.error(res.error || res.region?.error || tr('ELF 地区解锁失败', 'ELF region unlock failed'));
      printDiagnosticBlock(res, { command: `elf --${mode}`, client: 'elf', targetPath: target, json: jsonOut });
    } else if (mode === 'analyze') {
      console.log(
        `[${res.status}] ${res.targetPath} (ELF64 ${res.arch}, branchOffset=0x${res.branchOffset.toString(16)})`
      );
    } else {
      console.log(
        res.modified
          ? tr(
              `已修补: ${res.targetPath} (ELF64 ${res.region.arch} @ 0x${res.region.branchOffset.toString(16)})`,
              `patched: ${res.targetPath} (ELF64 ${res.region.arch} @ 0x${res.region.branchOffset.toString(16)})`
            )
          : tr(`已处于地区解锁状态: ${res.targetPath}`, `already patched: ${res.targetPath}`)
      );
    }
    if (mode === 'apply' && res.ok) {
      notifyPatchSuccess({ json: jsonOut });
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: `elf --${mode}`, client: 'elf', targetPath: target, json: jsonOut });
    }
    return 1;
  }
}

function runMachoCli(argv) {
  const usage = `${usagePrefix()} node unlock.js macho <--analyze|--apply> <macho_binary|.app> [--json]`;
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
      console.log(usage);
      return 0;
    } else if (!a.startsWith('-') && !target) {
      target = a;
    } else {
      console.error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      return 2;
    }
  }
  if (!mode || !target) {
    console.error(usage);
    return 2;
  }
  try {
    const res =
      mode === 'apply' ? machoUnlock.applyRegionUnlock(target) : machoUnlock.analyzeRegionUnlock(target);
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!res.ok) {
      console.error(res.error || tr('Mach-O 地区解锁失败', 'Mach-O region unlock failed'));
      printDiagnosticBlock(res, { command: `macho --${mode}`, client: 'macho', targetPath: target, json: jsonOut });
    } else if (mode === 'analyze') {
      console.log(
        `[${res.status}] ${res.targetPath} (Mach-O ${res.arch}, branchOffset=0x${res.branchOffset.toString(16)})`
      );
    } else {
      console.log(
        res.alreadyPatched
          ? tr(`已处于地区解锁状态: ${res.targetPath}`, `already patched: ${res.targetPath}`)
          : tr(
              `已修补: ${res.targetPath} (Mach-O ${res.arch} @ 0x${res.branchOffset.toString(16)})`,
              `patched: ${res.targetPath} (Mach-O ${res.arch} @ 0x${res.branchOffset.toString(16)})`
            )
      );
    }
    if (mode === 'apply' && res.ok) {
      notifyPatchSuccess({ json: jsonOut });
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: `macho --${mode}`, client: 'macho', targetPath: target, json: jsonOut });
    }
    return 1;
  }
}

function runSshAsarCli(argv) {
  let srcAsar = null;
  let destAsar = null;
  let exePath = null;
  let plistPath = null;
  let jsonOut = false;
  const usageStr = `${usagePrefix()} node unlock.js ssh-asar --src-asar <src_app.asar> [--dest-asar <dest_app.asar>] [--exe <ClonedAntigravity.exe>] [--plist <Contents/Info.plist>] [--json]`;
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
      } else if (a === '--plist') {
        plistPath = readRequiredOptionValue(argv, i, '--plist');
        i++;
      } else if (a === '--json') {
        jsonOut = true;
      } else if (a === '-h' || a === '--help') {
        console.log(usageStr);
        return 0;
      } else {
        throw new Error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      }
    }
  } catch (err) {
    console.error(err.message);
    console.error(usageStr);
    return 2;
  }
  if (!srcAsar) {
    console.error(usageStr);
    return 2;
  }
  try {
    const res = sshAsarUnlock.injectRemoteSshRegionIntoAsar({
      srcAsar,
      destAsar: destAsar || srcAsar,
      exePath,
      plistPath,
    });
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      console.log(res.headerSha256);
    } else {
      console.error(res.error);
      printDiagnosticBlock(res, { command: 'ssh-asar', client: 'remote-ssh', targetPath: srcAsar, json: jsonOut });
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: 'ssh-asar', client: 'remote-ssh', targetPath: srcAsar, json: jsonOut });
    }
    return 1;
  }
}

function parseIntervalCliArgs(argv, usage) {
  let intervalMinutes = 10;
  let jsonOut = false;
  let help = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--interval-minutes') {
      const raw = readRequiredOptionValue(argv, i, '--interval-minutes');
      const n = Number.parseInt(raw, 10);
      if (!Number.isFinite(n) || n < 1) {
        throw new Error(tr('--interval-minutes 必须为大于等于 1 的整数', '--interval-minutes must be an integer >= 1'));
      }
      intervalMinutes = n;
      i++;
    } else if (a === '--json') {
      jsonOut = true;
    } else if (a === '-h' || a === '--help') {
      help = true;
    } else {
      throw new Error(`${tr(`未知参数: ${a}`, `Unknown option: ${a}`)}\n${usage}`);
    }
  }
  return { intervalMinutes, jsonOut, help };
}

function runLinuxTimerCli(sub, argv) {
  const usage =
    sub === 'install-timer'
      ? `${usagePrefix()} node unlock.js install-timer [--interval-minutes <N>] [--json]`
      : `${usagePrefix()} node unlock.js ${sub} [--json]`;
  let parsed;
  try {
    parsed = parseIntervalCliArgs(argv, usage);
    if (sub !== 'install-timer' && argv.includes('--interval-minutes')) {
      throw new Error(`${tr('未知参数: --interval-minutes', 'Unknown option: --interval-minutes')}\n${usage}`);
    }
  } catch (err) {
    console.error(err.message);
    return 2;
  }
  if (parsed.help) {
    console.log(usage);
    return 0;
  }

  try {
    if (sub === 'install-timer') {
      const res = unlockManager.installLinuxTimer({ intervalMinutes: parsed.intervalMinutes });
      const triggerUnitName = `${unlockManager.SYSTEMD_SERVICE_NAME}.${res.triggerMode === 'path' ? 'path' : 'timer'}`;
      const triggerUnitPath = res.triggerMode === 'path' ? res.pathUnitPath : res.timerPath;
      if (parsed.jsonOut) {
        console.log(JSON.stringify(res, null, 2));
      } else if (!res.ok) {
        console.error(
          tr(
            `已写入 ${res.servicePath} 和 ${triggerUnitPath}`,
            `Wrote ${res.servicePath} and ${triggerUnitPath}`
          )
        );
        console.error(
          tr(
            '但 systemctl --user 启用失败（当前会话可能没有 systemd 用户总线）：',
            'However, systemctl --user failed to enable the unit (user systemd bus may be unavailable):'
          )
        );
        console.error(`  ${res.systemctlError}`);
        console.error(
          tr(
            `可手动启用: systemctl --user daemon-reload && systemctl --user enable --now ${triggerUnitName}`,
            `Enable manually: systemctl --user daemon-reload && systemctl --user enable --now ${triggerUnitName}`
          )
        );
        console.error(tr(`或改用 cron: ${res.cronFallback}`, `Or use cron instead: ${res.cronFallback}`));
      } else {
        if (res.triggerMode === 'path') {
          console.log(
            tr(
              `已启用 ${triggerUnitName}（目录变更触发）`,
              `Enabled ${triggerUnitName} (directory change trigger)`
            )
          );
          console.log(`  service: ${res.servicePath}`);
          console.log(`  path:    ${res.pathUnitPath}`);
        } else {
          console.log(
            tr(
              `已启用 ${triggerUnitName}（每 ${res.intervalMinutes} 分钟自动巡检一次）`,
              `Enabled ${triggerUnitName} (auto-check every ${res.intervalMinutes} minutes)`
            )
          );
          console.log(`  service: ${res.servicePath}`);
          console.log(`  timer:   ${res.timerPath}`);
        }
        if (res.runtimeScript) console.log(`  runtime: ${res.runtimeScript}`);
      }
      return res.ok ? 0 : 1;
    }

    if (sub === 'uninstall-timer') {
      const res = unlockManager.uninstallLinuxTimer();
      if (parsed.jsonOut) {
        console.log(JSON.stringify(res, null, 2));
      } else if (res.removed.length > 0) {
        console.log(tr(`已移除: ${res.removed.join(', ')}`, `Removed: ${res.removed.join(', ')}`));
      } else {
        console.log(tr('没有已安装的 systemd 用户定时器。', 'No systemd user timer is installed.'));
      }
      return 0;
    }

    const res = unlockManager.statusLinuxTimer();
    if (parsed.jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(
        `service: ${res.servicePath} ${
          res.serviceExists ? tr('(已存在)', '(exists)') : tr('(缺失)', '(missing)')
        }`
      );
      console.log(
        `timer:   ${res.timerPath} ${
          res.timerExists ? tr('(已存在)', '(exists)') : tr('(缺失)', '(missing)')
        }`
      );
      if (res.stdout) console.log(res.stdout);
      else if (res.stderr) console.error(res.stderr);
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (parsed.jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: sub, client: 'linux-timer', json: parsed.jsonOut });
    }
    return 1;
  }
}

function runWindowsTaskCli(sub, argv) {
  const usage =
    sub === 'install-task'
      ? `${usagePrefix()} node unlock.js install-task [--interval-minutes <N>] [--json]`
      : `${usagePrefix()} node unlock.js ${sub} [--json]`;
  let parsed;
  try {
    parsed = parseIntervalCliArgs(argv, usage);
    if (sub !== 'install-task' && argv.includes('--interval-minutes')) {
      throw new Error(`${tr('未知参数: --interval-minutes', 'Unknown option: --interval-minutes')}\n${usage}`);
    }
  } catch (err) {
    console.error(err.message);
    return 2;
  }
  if (parsed.help) {
    console.log(usage);
    return 0;
  }

  try {
    if (sub === 'install-task') {
      const res = unlockManager.installWindowsTask({ intervalMinutes: parsed.intervalMinutes });
      if (parsed.jsonOut) {
        console.log(JSON.stringify(res, null, 2));
      } else if (!res.ok) {
        console.error(res.error);
      } else {
        console.log(
          tr(
            `已注册 Windows 计划任务 ${res.taskName}（每 ${res.intervalMinutes} 分钟静默巡检一次）`,
            `Registered Windows Scheduled Task ${res.taskName} (silent auto-check every ${res.intervalMinutes} minutes)`
          )
        );
      }
      return res.ok ? 0 : 1;
    }

    if (sub === 'uninstall-task') {
      const res = unlockManager.uninstallWindowsTask();
      if (parsed.jsonOut) {
        console.log(JSON.stringify(res, null, 2));
      } else if (!res.ok) {
        console.error(res.error);
      } else {
        console.log(
          tr(
            `已移除 Windows 计划任务 ${res.taskName}`,
            `Removed Windows Scheduled Task ${res.taskName}`
          )
        );
      }
      return res.ok ? 0 : 1;
    }

    const res = unlockManager.statusWindowsTask();
    if (parsed.jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.stdout) {
      console.log(res.stdout);
    } else if (res.stderr) {
      console.error(res.stderr);
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (parsed.jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: sub, client: 'windows-task', json: parsed.jsonOut });
    }
    return 1;
  }
}


function runUnlockAllCli(argv) {
  const usage = `${usagePrefix()} node unlock.js unlock [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--dry-run] [--quiet] [--json]`;
  const opts = {
    srcDir: null,
    appDir: null,
    withRemoteSsh: false,
    createShortcut: false,
    signIdentity: '-',
    selfSign: false,
    certThumbprint: null,
    noOverwrite: false,
    skipCodesign: false,
    noCli: false,
    noVscode: false,
    noDesktop: false,
    noHub: false,
    dryRun: false,
    quiet: false,
    json: false,
    help: false,
  };

  try {
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--from') {
        opts.srcDir = readRequiredOptionValue(argv, i, '--from');
        i++;
      } else if (a === '--app') {
        opts.appDir = readRequiredOptionValue(argv, i, '--app');
        i++;
      } else if (a === '--with-remote-ssh') {
        opts.withRemoteSsh = true;
      } else if (a === '--create-shortcut') {
        opts.createShortcut = true;
      } else if (a === '--sign-identity') {
        opts.signIdentity = readRequiredOptionValue(argv, i, '--sign-identity');
        i++;
      } else if (a === '--self-sign') {
        opts.selfSign = true;
      } else if (a === '--cert-thumbprint') {
        opts.certThumbprint = readRequiredOptionValue(argv, i, '--cert-thumbprint');
        i++;
      } else if (a === '--no-overwrite') {
        opts.noOverwrite = true;
      } else if (a === '--skip-codesign') {
        opts.skipCodesign = true;
      } else if (a === '--no-cli') {
        opts.noCli = true;
      } else if (a === '--no-vscode') {
        opts.noVscode = true;
      } else if (a === '--no-desktop') {
        opts.noDesktop = true;
      } else if (a === '--no-hub') {
        opts.noHub = true;
      } else if (a === '--dry-run') {
        opts.dryRun = true;
      } else if (a === '--quiet' || a === '-q') {
        opts.quiet = true;
      } else if (a === '--json') {
        opts.json = true;
      } else if (a === '-h' || a === '--help') {
        opts.help = true;
      } else {
        throw new Error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      }
    }
  } catch (err) {
    console.error(err.message);
    console.error(usage);
    return 2;
  }

  if (opts.help) {
    console.log(usage);
    return 0;
  }

  try {
    const res = unlockManager.runUnifiedUnlock(opts);
    const quiet = opts.quiet || opts.json;

    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
      return res.ok ? 0 : 1;
    }

    if (!quiet) {
      if (res.desktop && !res.desktop.skipped) {
        if (res.desktop.mode === 'shared_agy_backend') {
          console.log(`[ide-agy] ${res.desktop.backend_binary} (${res.desktop.format} ${res.desktop.arch})  status=${res.desktop.status}`);
        } else {
          console.log(`[built]   ${res.desktop.app_dir}`);
          console.log(tr(`  已修补服务二进制:   ${res.desktop.language_server} (${res.desktop.format} ${res.desktop.arch})`, `  patched LS:         ${res.desktop.language_server} (${res.desktop.format} ${res.desktop.arch})`));
          if (res.desktop.desktop_entry) {
            console.log(tr(`  桌面快捷方式:       ${res.desktop.desktop_entry}`, `  shortcut:           ${res.desktop.desktop_entry}`));
          }
        }
      }

      if (res.patch && res.patch.error) {
        console.error(res.patch.error);
      } else if (!res.hasAnyTarget) {
        console.log(
          tr(
            '未发现可处理的 Antigravity 客户端目标（请确认已安装桌面端、agy CLI、VSCode 扩展或 WSL2/Remote SSH 服务端）。',
            'No Antigravity client targets found (ensure Desktop, agy CLI, VSCode Extension, or WSL2/Remote SSH server is installed).'
          )
        );
      }

      for (const r of res.patch.results || []) {
        if (!r.ok) {
          console.error(`[failed]  ${r.path}  ${r.error || r.status}`);
          printDiagnosticBlock(r, { command: opts.dryRun ? 'unlock --dry-run' : 'unlock', client: r.kind, json: opts.json, quiet: opts.quiet });
        } else if (r.status === 'would_patch') {
          console.log(`[dry-run] ${r.path}  ${r.currentBytes} -> ${r.patchedBytes} @ 0x${r.branchOffset.toString(16)}`);
        } else if (!r.changed) {
          console.log(tr(`[skip]    ${r.path} 已处于地区解锁状态`, `[skip]    ${r.path} is already region-unlocked`));
        } else {
          console.log(tr(`[patched] ${r.path}  备份=${r.backup}`, `[patched] ${r.path}  backup=${r.backup}`));
        }
      }

      const pidEntries = Object.entries(res.patch.runningPids || {});
      if (pidEntries.length > 0) {
        console.log(
          tr(
            '\n提示: 以下目标仍在运行旧进程，重启 agy / VSCode / 重连 SSH 或 WSL2 后补丁生效：',
            '\nNote: The following targets still have running processes; restart agy / VSCode or reconnect SSH / WSL2 to apply:'
          )
        );
        for (const [real, pids] of pidEntries) {
          console.log(`  PID ${pids.join(',')}  ${real}`);
        }
      }
    }

    const anyPatched =
      (!res.desktop.skipped && res.desktop.ok) ||
      (res.patch.results || []).some((r) => r.ok && r.status === 'patched');
    if (res.ok && !opts.dryRun && anyPatched) {
      notifyPatchSuccess({ quiet, json: opts.json });
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (opts.json) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: 'unlock', client: 'all', json: opts.json, quiet: opts.quiet });
    }
    return 1;
  }
}

function runRemoveDesktopCli(argv) {
  const usage = `${usagePrefix()} node unlock.js remove-desktop [--app <dir>] [--json]`;
  let appDir = null;
  let jsonOut = false;
  try {
    for (let i = 0; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--app') {
        appDir = readRequiredOptionValue(argv, i, '--app');
        i++;
      } else if (a === '--json') {
        jsonOut = true;
      } else if (a === '-h' || a === '--help') {
        console.log(usage);
        return 0;
      } else {
        throw new Error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      }
    }
  } catch (err) {
    console.error(err.message);
    console.error(usage);
    return 2;
  }

  try {
    const res = unlockManager.removeIsolatedDesktopCopy({ appDir });
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!res.existed) {
      console.log(tr(`未发现桌面端独立副本: ${res.appDir}`, `No isolated desktop copy found: ${res.appDir}`));
    } else {
      if (res.removedApp) {
        console.log(tr(`已移除桌面端独立副本: ${res.removedApp}`, `Removed isolated desktop copy: ${res.removedApp}`));
      }
      if (res.removedShortcut) {
        console.log(tr(`已移除快捷方式: ${res.removedShortcut}`, `Removed shortcut: ${res.removedShortcut}`));
      }
    }
    return 0;
  } catch (err) {
    if (jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: 'remove-desktop', client: 'desktop', targetPath: appDir, json: jsonOut });
    }
    return 1;
  }
}

function runAutoBinaryCli(argv) {
  const usage = `${usagePrefix()} node unlock.js binary <--analyze|--apply> <binary_path> [--json]`;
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
      console.log(usage);
      return 0;
    } else if (!a.startsWith('-') && !target) {
      target = a;
    } else {
      console.error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      return 2;
    }
  }
  if (!mode || !target) {
    console.error(usage);
    return 2;
  }
  try {
    const res =
      mode === 'apply' ? unlockManager.patchBinaryFile(target) : unlockManager.analyzeBinaryFile(target);
    const fmtLabel = res.kind === 'pe' ? 'PE32+' : res.kind === 'elf' ? 'ELF64' : 'Mach-O';
    const arch = res.arch || (res.region && res.region.arch) || '?';
    const branchOff = res.branchOffset ?? (res.region && res.region.branchOffset);
    const branchHex = typeof branchOff === 'number' ? `0x${branchOff.toString(16)}` : '?';
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (!res.ok) {
      console.error(res.error || (res.region && res.region.error) || tr(`${fmtLabel} 地区解锁失败`, `${fmtLabel} region unlock failed`));
      printDiagnosticBlock(res, { command: `binary --${mode}`, client: res.kind, targetPath: target, json: jsonOut });
    } else if (mode === 'analyze') {
      console.log(`[${res.status}] ${res.targetPath} (${fmtLabel} ${arch}, branchOffset=${branchHex})`);
    } else {
      const already = res.alreadyPatched || res.modified === false;
      console.log(
        already
          ? tr(`已处于地区解锁状态: ${res.targetPath}`, `already patched: ${res.targetPath}`)
          : tr(
              `已修补: ${res.targetPath} (${fmtLabel} ${arch} @ ${branchHex})`,
              `patched: ${res.targetPath} (${fmtLabel} ${arch} @ ${branchHex})`
            )
      );
    }
    if (mode === 'apply' && res.ok) {
      notifyPatchSuccess({ json: jsonOut });
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: `binary --${mode}`, client: 'binary', targetPath: target, json: jsonOut });
    }
    return 1;
  }
}

function runUnifiedScheduleCli(sub, argv) {
  const usage =
    sub === 'install-schedule'
      ? `${usagePrefix()} node unlock.js install-schedule [--interval-minutes <N>] [--json]`
      : `${usagePrefix()} node unlock.js ${sub} [--json]`;
  let parsed;
  try {
    parsed = parseIntervalCliArgs(argv, usage);
    if (sub !== 'install-schedule' && argv.includes('--interval-minutes')) {
      throw new Error(`${tr('未知参数: --interval-minutes', 'Unknown option: --interval-minutes')}\n${usage}`);
    }
  } catch (err) {
    console.error(err.message);
    return 2;
  }
  if (parsed.help) {
    console.log(usage);
    return 0;
  }

  try {
    if (sub === 'install-schedule') {
      const res = unlockManager.installSchedule({ intervalMinutes: parsed.intervalMinutes });
      if (parsed.jsonOut) {
        console.log(JSON.stringify(res, null, 2));
      } else if (res.scheduler === 'schtasks') {
        if (!res.ok) console.error(res.error);
        else {
          console.log(
            tr(
              `已注册 Windows 计划任务 ${res.taskName}（每 ${res.intervalMinutes} 分钟静默巡检一次）`,
              `Registered Windows Scheduled Task ${res.taskName} (silent auto-check every ${res.intervalMinutes} minutes)`
            )
          );
          if (res.runtimeScript) console.log(`  runtime: ${res.runtimeScript}`);
        }
      } else if (res.scheduler === 'launchd') {
        if (!res.ok) {
          console.error(tr(`已写入 ${res.plistPath}，但 launchctl 加载失败: ${res.error}`, `Wrote ${res.plistPath}, but launchctl load failed: ${res.error}`));
        } else {
          if (res.triggerMode === 'watch-paths') {
            console.log(
              tr(
                `已启用 macOS LaunchAgent ${res.label}（WatchPaths 目录变更触发）`,
                `Enabled macOS LaunchAgent ${res.label} (WatchPaths directory trigger)`
              )
            );
          } else {
            console.log(
              tr(
                `已启用 macOS LaunchAgent ${res.label}（每 ${res.intervalMinutes} 分钟静默巡检一次）`,
                `Enabled macOS LaunchAgent ${res.label} (silent auto-check every ${res.intervalMinutes} minutes)`
              )
            );
          }
          console.log(`  plist:   ${res.plistPath}`);
          if (res.runtimeScript) console.log(`  runtime: ${res.runtimeScript}`);
          if (Array.isArray(res.watchPaths) && res.watchPaths.length > 0) {
            console.log(`  watch:   ${res.watchPaths.join(', ')}`);
          }
        }
      } else {
        const triggerUnitPath = res.triggerMode === 'path' ? res.pathUnitPath : res.timerPath;
        if (!res.ok) {
          console.error(tr(`已写入 ${res.servicePath} 和 ${triggerUnitPath}`, `Wrote ${res.servicePath} and ${triggerUnitPath}`));
          console.error(tr('但 systemctl --user 启用失败（当前会话可能没有 systemd 用户总线）：', 'However, systemctl --user failed to enable the unit (user systemd bus may be unavailable):'));
          console.error(`  ${res.systemctlError}`);
          console.error(tr(`或改用 cron: ${res.cronFallback}`, `Or use cron instead: ${res.cronFallback}`));
        } else {
          if (res.triggerMode === 'path') {
            console.log(
              tr(
                `已启用 ${unlockManager.SYSTEMD_SERVICE_NAME}.path（目录变更触发）`,
                `Enabled ${unlockManager.SYSTEMD_SERVICE_NAME}.path (directory change trigger)`
              )
            );
            console.log(`  service: ${res.servicePath}`);
            console.log(`  path:    ${res.pathUnitPath}`);
          } else {
            console.log(
              tr(
                `已启用 ${unlockManager.SYSTEMD_SERVICE_NAME}.timer（每 ${res.intervalMinutes} 分钟自动巡检一次）`,
                `Enabled ${unlockManager.SYSTEMD_SERVICE_NAME}.timer (auto-check every ${res.intervalMinutes} minutes)`
              )
            );
            console.log(`  service: ${res.servicePath}`);
            console.log(`  timer:   ${res.timerPath}`);
          }
          if (res.runtimeScript) console.log(`  runtime: ${res.runtimeScript}`);
        }
      }
      return res.ok ? 0 : 1;
    }

    if (sub === 'uninstall-schedule') {
      const res = unlockManager.uninstallSchedule();
      if (parsed.jsonOut) {
        console.log(JSON.stringify(res, null, 2));
      } else if (res.scheduler === 'schtasks') {
        if (!res.ok) console.error(res.error);
        else console.log(tr(`已移除 Windows 计划任务 ${res.taskName}`, `Removed Windows Scheduled Task ${res.taskName}`));
      } else if (res.scheduler === 'launchd') {
        if (res.removed.length > 0) {
          console.log(tr(`已移除 macOS LaunchAgent: ${res.removed.join(', ')}`, `Removed macOS LaunchAgent: ${res.removed.join(', ')}`));
        } else {
          console.log(tr('没有已安装的 macOS LaunchAgent 定时任务。', 'No macOS LaunchAgent schedule is installed.'));
        }
      } else {
        if (res.removed.length > 0) {
          console.log(tr(`已移除: ${res.removed.join(', ')}`, `Removed: ${res.removed.join(', ')}`));
        } else {
          console.log(tr('没有已安装的 systemd 用户定时器。', 'No systemd user timer is installed.'));
        }
      }
      return res.ok ? 0 : 1;
    }

    const res = unlockManager.statusSchedule();
    if (parsed.jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.scheduler === 'schtasks') {
      if (res.stdout) console.log(res.stdout);
      else if (res.stderr) console.error(res.stderr);
    } else if (res.scheduler === 'launchd') {
      console.log(`plist: ${res.plistPath} ${res.plistExists ? tr('(已存在)', '(exists)') : tr('(缺失)', '(missing)')}`);
      if (res.stdout) console.log(res.stdout);
      else if (res.stderr) console.error(res.stderr);
    } else {
      console.log(`service: ${res.servicePath} ${res.serviceExists ? tr('(已存在)', '(exists)') : tr('(缺失)', '(missing)')}`);
      console.log(`timer:   ${res.timerPath} ${res.timerExists ? tr('(已存在)', '(exists)') : tr('(缺失)', '(missing)')}`);
      if (res.stdout) console.log(res.stdout);
      else if (res.stderr) console.error(res.stderr);
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (parsed.jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message || String(err) }, null, 2));
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, { command: sub, client: 'schedule', json: parsed.jsonOut });
    }
    return 1;
  }
}

function printHelp() {
  if (isChineseLocale()) {
    console.log(`Antigravity 多客户端独立地区解锁工具 v${unlockManager.TOOL_VERSION}（纯 Node.js 零外部依赖，全平台统一命令）

子命令:
  node unlock.js unlock [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--dry-run] [--quiet] [--json]
      全平台一键解锁：自动按当前系统构建桌面端独立副本（若已安装）并备份修补全部已发现的客户端目标

  node unlock.js status [--binary <path>] [--glob <pattern>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--strict] [--json]
      只读检测本机各客户端（agy CLI / VSCode 扩展 / 桌面克隆版 / Linux & WSL2 Hub）解锁状态与运行 PID

  node unlock.js patch [--dry-run] [--binary <path>] [--glob <pattern>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--out <path>] [--quiet] [--json]
      一键备份（写入 manifest.json）并修补所有已发现或指定的目标二进制

  node unlock.js restore [--include-desktop] [--app <dir>] [--binary <path>] [--force] [--quiet] [--json]
      从 manifest.json 备份清单校验 SHA-256 并幂等原子还原全部或指定目标二进制（加 --include-desktop 同步移除桌面端独立副本与快捷方式）

  node unlock.js build-desktop [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--stage-only] [--no-overwrite] [--json]
      只读克隆官方 Windows 11 / macOS / Linux 桌面端并生成独立地区解锁副本（自动按系统执行重签、沙箱适配与快捷方式创建）

  node unlock.js remove-desktop [--app <dir>] [--json]
      安全移除当前系统的桌面端独立解锁副本及对应快捷方式（官方原版目录全程只读保护）

  node unlock.js desktop <--analyze|--apply> <ClonedApp|language_server[.exe]> [--json]
      检测或修补已克隆的桌面端目录 (.app / Windows / Linux) 或 language_server[.exe]

  node unlock.js cli [--analyze|--apply] [--binary <path>] [--strict] [--json]
      检测或修补本机 agy CLI（自动适配 Windows PE32+、macOS Mach-O / Homebrew wrapper、Linux ELF64）

  node unlock.js vscode [--analyze|--apply] [--binary <path>] [--json]
      检测或修补 Google Antigravity VSCode 扩展后端 (~/.gemini/bin/agy 或 %USERPROFILE%\\.gemini\\bin\\agy.exe)

  node unlock.js binary <--analyze|--apply> <binary_path> [--json]
      自动识别二进制格式（PE32+ / Mach-O / ELF64）并直接检测或修补（兼容旧别名: pe / elf / macho）

  node unlock.js locate [<binary>|--cli|--vscode] [--binary <path>] [--json]
      只读定位并打印目标二进制的 Go .gopclntab 地区校验符号地址与分支偏移

  node unlock.js ssh-asar --src-asar <src> [--dest-asar <dest>] [--exe <Antigravity.exe>] [--plist <Info.plist>] [--json]
      向桌面端副本 app.asar 注入纯 Node.js Remote SSH 远端 Linux 自动解锁钩子并同步完整性摘要

  node unlock.js install-schedule [--interval-minutes <N>] | uninstall-schedule | schedule-status [--json]
      全平台自动巡检后台定时任务（Windows 计划任务 / macOS launchd / Linux systemd --user 自动适配）
      兼容旧别名: install-task/uninstall-task/task-status (Windows) | install-timer/uninstall-timer/timer-status (Linux)
`);
    return;
  }

  console.log(`Antigravity Standalone Multi-Client Region Unlocker v${unlockManager.TOOL_VERSION} (Pure Node.js, Zero Dependencies, Unified Cross-Platform CLI)

Commands:
  node unlock.js unlock [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--dry-run] [--quiet] [--json]
      One-command all-in-one unlock: automatically builds isolated Desktop copy (if installed) and backs up & patches all discovered local clients

  node unlock.js status [--binary <path>] [--glob <pattern>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--strict] [--json]
      Read-only check of unlock status and running PIDs across agy CLI, VSCode Extension, Cloned Desktop, and Linux/WSL2 Hub

  node unlock.js patch [--dry-run] [--binary <path>] [--glob <pattern>] [--no-cli] [--no-vscode] [--no-desktop] [--no-hub] [--out <path>] [--quiet] [--json]
      Back up (recorded in manifest.json) and patch all discovered or specified client binaries

  node unlock.js restore [--include-desktop] [--app <dir>] [--binary <path>] [--force] [--quiet] [--json]
      Verify SHA-256 against manifest.json backups and idempotently restore all or specified binaries (pass --include-desktop to also remove cloned Desktop copy & shortcut)

  node unlock.js build-desktop [--from <dir>] [--app <dir>] [--with-remote-ssh] [--create-shortcut] [--sign-identity <id>] [--self-sign] [--cert-thumbprint <hex>] [--stage-only] [--no-overwrite] [--json]
      Clone official Windows 11 / macOS / Linux Desktop app read-only and build an isolated region-unlocked copy (auto-handles signing, sandbox, and shortcuts per OS)

  node unlock.js remove-desktop [--app <dir>] [--json]
      Safely remove the isolated Desktop copy and its shortcut for the current OS (official installation remains untouched)

  node unlock.js desktop <--analyze|--apply> <ClonedApp|language_server[.exe]> [--json]
      Analyze or patch an existing cloned Desktop directory (.app / Windows / Linux) or language_server[.exe]

  node unlock.js cli [--analyze|--apply] [--binary <path>] [--strict] [--json]
      Analyze or patch local agy CLI (auto-handles Windows PE32+, macOS Mach-O / Homebrew wrapper, Linux ELF64)

  node unlock.js vscode [--analyze|--apply] [--binary <path>] [--json]
      Analyze or patch Google Antigravity VSCode Extension backend (~/.gemini/bin/agy or %USERPROFILE%\\.gemini\\bin\\agy.exe)

  node unlock.js binary <--analyze|--apply> <binary_path> [--json]
      Auto-detect container format (PE32+ / Mach-O / ELF64) and directly analyze or patch any binary (legacy aliases: pe / elf / macho)

  node unlock.js locate [<binary>|--cli|--vscode] [--binary <path>] [--json]
      Read-only locate and print Go .gopclntab region-check symbol addresses and branch offsets

  node unlock.js ssh-asar --src-asar <src> [--dest-asar <dest>] [--exe <Antigravity.exe>] [--plist <Info.plist>] [--json]
      Inject pure Node.js Remote SSH Linux auto-unlock hook into cloned app.asar and sync integrity digests

  node unlock.js install-schedule [--interval-minutes <N>] | uninstall-schedule | schedule-status [--json]
      Cross-platform background auto-repair scheduler (auto-dispatches to Windows schtasks, macOS launchd, or Linux systemd --user)
      Legacy aliases: install-task/uninstall-task/task-status (Windows) | install-timer/uninstall-timer/timer-status (Linux)
`);
}

function main(argv = process.argv.slice(2)) {
  const sub = argv[0];
  if (!sub || sub === '-h' || sub === '--help' || sub === 'help') {
    printHelp();
    return 0;
  }
  if (sub === '-v' || sub === '--version' || sub === 'version') {
    console.log(`antigravity-unlock ${unlockManager.TOOL_VERSION}`);
    return 0;
  }
  const rest = argv.slice(1);
  if (sub === 'unlock' || sub === 'all') return runUnlockAllCli(rest);
  if (sub === 'status') return runStatus(rest);
  if (sub === 'patch') return runPatchCli(rest);
  if (sub === 'restore') return runRestoreCli(rest);
  if (sub === 'build-desktop') return runBuildDesktopCli(rest);
  if (sub === 'remove-desktop' || sub === 'clean-desktop') return runRemoveDesktopCli(rest);
  if (sub === 'locate') return runLocateCli(rest);
  if (sub === 'desktop') return desktopScript.runCli(rest);
  if (sub === 'cli') return cliScript.runCli(rest);
  if (sub === 'vscode') return vscodeScript.main(rest);
  if (sub === 'binary') return runAutoBinaryCli(rest);
  if (sub === 'pe') return runPeCli(rest);
  if (sub === 'elf') return runElfCli(rest);
  if (sub === 'macho') return runMachoCli(rest);
  if (sub === 'ssh-asar') return runSshAsarCli(rest);
  if (sub === 'install-schedule' || sub === 'uninstall-schedule' || sub === 'schedule-status') {
    return runUnifiedScheduleCli(sub, rest);
  }
  if (sub === 'install-timer' || sub === 'uninstall-timer' || sub === 'timer-status') {
    return runLinuxTimerCli(sub, rest);
  }
  if (sub === 'install-task' || sub === 'uninstall-task' || sub === 'task-status') {
    return runWindowsTaskCli(sub, rest);
  }

  console.error(tr(`未知子命令: ${sub}`, `Unknown subcommand: ${sub}`));
  printHelp();
  return 2;
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = {
  main,
};
