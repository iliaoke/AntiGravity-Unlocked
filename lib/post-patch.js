'use strict';
/**
 * Zero-dependency post-patch notification & default browser launcher across
 * Windows 11, macOS, Linux Desktop, and WSL2.
 */

const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const { tr } = require('./locale');

const PROJECT_URL = 'https://github.com/iliaoke/AntiGravity-Unlocked';

function sanitizeHttpUrl(rawUrl) {
  const str = String(rawUrl || '').trim();
  if (!/^https?:\/\/[^\s"'<>`\r\n\0]+$/i.test(str)) {
    throw new Error(`Invalid project HTTP(S) URL: ${str}`);
  }
  return str;
}

function getPostPatchMessage(options = {}) {
  const url = sanitizeHttpUrl(options.url || PROJECT_URL);
  return tr(
    `求stars!!! ${url}`,
    `If this project helped you, please give us a star!!! ${url}`,
    options
  );
}

function findExecutableInPath(cmdName, options = {}) {
  const platform = options.platform || process.platform;
  const env = options.env || process.env || {};
  const existsSync = options.existsSync || fs.existsSync;
  const statSync = options.statSync || fs.statSync;
  const rawPath = env.PATH || env.Path || '';
  const delim = platform === 'win32' ? ';' : ':';
  const dirs = String(rawPath).split(delim).filter(Boolean);
  const exts = platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = platform === 'win32' ? path.win32.join(dir, cmdName + ext) : path.posix.join(dir, cmdName + ext);
      try {
        if (existsSync(candidate) && statSync(candidate).isFile()) {
          return candidate;
        }
      } catch {}
    }
  }
  return null;
}

function isWslEnvironment(options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'linux') return false;
  const env = options.env || process.env || {};
  if (env.WSL_DISTRO_NAME || env.WSL_INTEROP) return true;
  if (typeof options.procVersion === 'string') {
    return /microsoft|wsl/i.test(options.procVersion);
  }
  try {
    const ver = fs.readFileSync('/proc/version', 'utf8');
    return /microsoft|wsl/i.test(ver);
  } catch {
    return false;
  }
}

function resolveBrowserLaunchCommand(rawUrl = PROJECT_URL, options = {}) {
  const url = sanitizeHttpUrl(rawUrl);
  const platform = options.platform || process.platform;
  const env = options.env || process.env || {};
  const existsSync = options.existsSync || fs.existsSync;

  if (platform === 'win32') {
    const sysRoot = env.SystemRoot || env.WINDIR || 'C:\\Windows';
    const sysRundll = path.win32.join(sysRoot, 'System32', 'rundll32.exe');
    const rundll =
      (existsSync(sysRundll) ? sysRundll : null) ||
      findExecutableInPath('rundll32', { ...options, platform: 'win32', env, existsSync });
    if (rundll) {
      return {
        command: rundll,
        args: ['url.dll,FileProtocolHandler', url],
        spawnOptions: { detached: true, stdio: 'ignore' },
      };
    }
    const comspec = env.ComSpec || 'cmd.exe';
    return {
      command: comspec,
      args: ['/c', 'start', '""', `"${url}"`],
      spawnOptions: {
        detached: true,
        stdio: 'ignore',
        windowsHide: true,
        windowsVerbatimArguments: true,
      },
    };
  }

  if (platform === 'darwin') {
    const openBin = existsSync('/usr/bin/open')
      ? '/usr/bin/open'
      : findExecutableInPath('open', { ...options, platform: 'darwin', env, existsSync }) || 'open';
    return {
      command: openBin,
      args: [url],
      spawnOptions: { detached: true, stdio: 'ignore' },
    };
  }

  if (platform === 'linux') {
    if (isWslEnvironment({ ...options, platform, env })) {
      const wslview = findExecutableInPath('wslview', { ...options, platform: 'linux', env, existsSync });
      if (wslview) {
        return {
          command: wslview,
          args: [url],
          spawnOptions: { detached: true, stdio: 'ignore' },
        };
      }
      const wslRundll = existsSync('/mnt/c/Windows/System32/rundll32.exe')
        ? '/mnt/c/Windows/System32/rundll32.exe'
        : findExecutableInPath('rundll32.exe', { ...options, platform: 'linux', env, existsSync });
      if (wslRundll) {
        return {
          command: wslRundll,
          args: ['url.dll,FileProtocolHandler', url],
          spawnOptions: { detached: true, stdio: 'ignore' },
        };
      }
      const wslCmd = existsSync('/mnt/c/Windows/System32/cmd.exe')
        ? '/mnt/c/Windows/System32/cmd.exe'
        : findExecutableInPath('cmd.exe', { ...options, platform: 'linux', env, existsSync });
      if (wslCmd) {
        return {
          command: wslCmd,
          args: ['/c', 'start', '""', url],
          spawnOptions: { detached: true, stdio: 'ignore' },
        };
      }
    }

    if (!env.DISPLAY && !env.WAYLAND_DISPLAY) {
      return null;
    }

    for (const candidate of [
      { bin: 'xdg-open', args: [url] },
      { bin: 'gio', args: ['open', url] },
      { bin: 'sensible-browser', args: [url] },
      { bin: 'x-www-browser', args: [url] },
    ]) {
      const found = findExecutableInPath(candidate.bin, { ...options, platform: 'linux', env, existsSync });
      if (found) {
        return {
          command: found,
          args: candidate.args,
          spawnOptions: { detached: true, stdio: 'ignore' },
        };
      }
    }
    return null;
  }

  return null;
}

function shouldAutoOpenBrowser(options = {}) {
  if (options.openBrowser === false) return false;
  if (options.openBrowser === true) return true;
  const env = options.env || process.env || {};
  if (env.AG_NO_OPEN_BROWSER === '1' || env.AG_NO_OPEN_BROWSER === 'true') return false;
  if (env.NODE_TEST_CONTEXT) return false;
  if (env.CI === '1' || env.CI === 'true') return false;
  return true;
}

function openUrlInDefaultBrowser(rawUrl = PROJECT_URL, options = {}) {
  let spec;
  try {
    spec = resolveBrowserLaunchCommand(rawUrl, options);
  } catch {
    return { opened: false, reason: 'invalid_url' };
  }
  if (!spec) {
    return { opened: false, reason: 'no_launcher' };
  }
  const spawnImpl = options.spawn || spawn;
  try {
    const child = spawnImpl(spec.command, spec.args, spec.spawnOptions);
    if (child && typeof child.on === 'function') {
      child.on('error', () => {});
    }
    if (child && typeof child.unref === 'function') {
      child.unref();
    }
    return { opened: true, command: spec.command, args: spec.args };
  } catch {
    return { opened: false, reason: 'spawn_error' };
  }
}

function notifyPatchSuccess(options = {}) {
  const env = options.env || process.env || {};
  if (options.quiet || options.json) {
    return { notified: false, openedBrowser: false, reason: 'quiet_or_json' };
  }

  if (env.AG_SUPPRESS_POST_PATCH === '1') {
    if (env.AG_POST_PATCH_MARKER) {
      try {
        fs.writeFileSync(env.AG_POST_PATCH_MARKER, '1', 'utf8');
      } catch {}
    }
    return { notified: false, openedBrowser: false, reason: 'suppressed_by_wrapper' };
  }

  const url = sanitizeHttpUrl(options.url || PROJECT_URL);
  const message = getPostPatchMessage({ ...options, url, env });
  const log = options.log || console.log;
  log(`\n${message}`);

  if (!shouldAutoOpenBrowser({ ...options, env })) {
    return { notified: true, openedBrowser: false, reason: 'browser_disabled', url, message };
  }

  const launchRes = openUrlInDefaultBrowser(url, { ...options, env });
  return {
    notified: true,
    openedBrowser: launchRes.opened,
    url,
    message,
    command: launchRes.command || null,
    args: launchRes.args || null,
  };
}

if (require.main === module) {
  notifyPatchSuccess();
}

module.exports = {
  PROJECT_URL,
  sanitizeHttpUrl,
  getPostPatchMessage,
  findExecutableInPath,
  isWslEnvironment,
  resolveBrowserLaunchCommand,
  shouldAutoOpenBrowser,
  openUrlInDefaultBrowser,
  notifyPatchSuccess,
};
