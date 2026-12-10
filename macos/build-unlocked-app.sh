#!/bin/bash
# macOS (Apple Silicon ARM64 / Intel x86-64 / Universal2) 桌面端纯净地区解锁副本构建脚本（纯 Node.js 驱动）
#
# 仅保留国家/地区限制解锁逻辑，零 UI 注入、零汉化、零监控条、零代理/自动升级改动：
#   1. 只读读取本机 /Applications/Antigravity.app 或 /Applications/Antigravity IDE.app（严禁改动原版包）
#   2. 若为内置 language_server 的桌面版（Antigravity.app 或 Antigravity IDE.app <= 2.5.5）：
#      克隆到独立副本（默认 /Applications/Antigravity-Unlocked.app），修补 language_server 并完成 codesign 重签
#   3. 若为新版独立 Antigravity IDE.app (>= 2.6.0，不再内置 language_server，改调 ~/.gemini/bin/agy --hub)：
#      自动委托 Node.js 解锁其共享后端 ~/.gemini/bin/agy（无需冗余克隆 .app）
#   4. 可选 --with-remote-ssh：仅在副本 app.asar 的 dist/remote/bootstrapScript.js 注入
#      纯 Node.js 远端 Linux language_server 自动地区解锁钩子并同步 Info.plist ElectronAsarIntegrity

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

SRC=""
APP="/Applications/Antigravity-Unlocked.app"
STAGE_ONLY=0
FORCE=1
WITH_REMOTE_SSH=0
SIGN_IDENTITY="-"

detect_is_zh() {
  local val token
  for val in "${AG_LANG:-}" "${LC_ALL:-}" "${LC_MESSAGES:-}" "${LANGUAGE:-}" "${LANG:-}"; do
    if [[ -n "$val" ]]; then
      token="${val%%:*}"
      if [[ -n "$token" ]]; then
        case "$token" in
          [Zz][Hh]|[Zz][Hh][-_.]*|[Cc][Hh][Ii][Nn][Ee][Ss][Ee]*|[Cc][Hh][Ss]|[Cc][Hh][Tt]) return 0 ;;
          *) return 1 ;;
        esac
      fi
    fi
  done
  if [[ "$(uname -s)" == "Darwin" ]] && command -v defaults >/dev/null 2>&1; then
    local mac_lang
    mac_lang="$(defaults read -g AppleLanguages 2>/dev/null | sed -n 's/^[[:space:]]*"\{0,1\}\([A-Za-z-]*\).*/\1/p' | head -n 1 || true)"
    case "$mac_lang" in
      [Zz][Hh]*) return 0 ;;
    esac
  fi
  return 1
}

IS_ZH=0
if detect_is_zh; then
  IS_ZH=1
fi

msg_ln() {
  if [[ $IS_ZH -eq 1 ]]; then
    printf '%s\n' "$1"
  else
    printf '%s\n' "$2"
  fi
}

err_ln() {
  msg_ln "$1" "$2" >&2
}

usage() {
  if [[ $IS_ZH -eq 1 ]]; then
    cat <<'EOF'
用法: bash macos/build-unlocked-app.sh [选项]

选项:
  --from <path>           指定只读源 Antigravity.app / Antigravity IDE.app 路径
  --app <path>            指定输出独立 .app 路径（默认: /Applications/Antigravity-Unlocked.app；严禁指向官方 .app）
  --with-remote-ssh       可选：同时向副本 app.asar 注入 Remote SSH 远端 Linux 自动地区解锁钩子（默认完全不改 app.asar）
  --sign-identity <id>    可选：指定本机代码签名证书名称或 SHA-1（默认使用 ad-hoc 签名 "-"）
  --stage-only            仅在 /tmp 临时目录构建并验签，不写入 /Applications
  --no-overwrite          输出路径已存在时不覆盖
  -h, --help              显示本帮助信息
EOF
  else
    cat <<'EOF'
Usage: bash macos/build-unlocked-app.sh [options]

Options:
  --from <path>           Specify read-only source Antigravity.app / Antigravity IDE.app path
  --app <path>            Specify isolated output .app path (default: /Applications/Antigravity-Unlocked.app; never point to official .app)
  --with-remote-ssh       Optional: inject Remote SSH Linux auto-unlock hook into cloned app.asar (app.asar is untouched by default)
  --sign-identity <id>    Optional: specify local codesign certificate name or SHA-1 (defaults to ad-hoc signing "-")
  --stage-only            Build and verify signature under /tmp staging directory only without writing to /Applications
  --no-overwrite          Do not overwrite if output path already exists
  -h, --help              Show this help message
EOF
  fi
}

require_arg() {
  if [[ $# -lt 2 || -z "${2:-}" ]]; then
    err_ln "选项 $1 需要提供参数值" "Option $1 requires a value"
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from)
      require_arg "$@"
      SRC="$2"
      shift 2
      ;;
    --app)
      require_arg "$@"
      APP="$2"
      shift 2
      ;;
    --with-remote-ssh)
      WITH_REMOTE_SSH=1
      shift
      ;;
    --sign-identity)
      require_arg "$@"
      SIGN_IDENTITY="$2"
      shift 2
      ;;
    --stage-only)
      STAGE_ONLY=1
      shift
      ;;
    --no-overwrite)
      FORCE=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      err_ln "未知参数: $1" "Unknown option: $1"
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  err_ln "此脚本仅用于构建 macOS 桌面客户端副本；Linux / Windows 环境请使用 node unlock.js build-desktop 或对应平台构建脚本" "This script is only for building macOS Desktop copies; on Linux / Windows use node unlock.js build-desktop or the platform script"
  exit 1
fi

command -v node >/dev/null 2>&1 || { err_ln "缺少 node，请先安装 Node.js (>= 18.18.0)" "Missing node; please install Node.js (>= 18.18.0) first"; exit 1; }
command -v codesign >/dev/null 2>&1 || { err_ln "缺少 codesign (Xcode Command Line Tools)" "Missing codesign (Xcode Command Line Tools)"; exit 1; }

find_ls_in_app() {
  local app_dir="$1"
  local rel
  for rel in \
    "Contents/Resources/bin/language_server" \
    "Contents/Resources/bin/language_server_macos" \
    "Contents/Resources/bin/language_server_macos_arm" \
    "Contents/Resources/bin/language_server_macos_arm64" \
    "Contents/Resources/bin/language_server_macos_x64" \
    "Contents/Resources/app/extensions/antigravity/bin/language_server" \
    "Contents/Resources/app/extensions/antigravity/bin/language_server_macos" \
    "Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm" \
    "Contents/Resources/app/extensions/antigravity/bin/language_server_macos_arm64" \
    "Contents/Resources/app/extensions/antigravity/bin/language_server_macos_x64"; do
    if [[ -f "$app_dir/$rel" ]]; then
      printf '%s\n' "$app_dir/$rel"
      return 0
    fi
  done
  return 1
}

# 严禁将输出目标指向官方 Antigravity.app / Antigravity IDE.app
node -e '
const path = require("path");
const { assertNotOfficialAntigravityApp } = require(path.join(process.argv[1], "lib", "guards.js"));
assertNotOfficialAntigravityApp(process.argv[2], "write target app");
' "$ROOT_DIR" "$APP"

if [[ $STAGE_ONLY -eq 0 && ( -e "$APP" || -L "$APP" ) && $FORCE -eq 0 ]]; then
  err_ln "输出路径已存在: $APP （已指定 --no-overwrite）" "Output path already exists: $APP (--no-overwrite specified)"
  exit 1
fi

if [[ -z "$SRC" ]]; then
  for cand in \
    "/Applications/Antigravity.app.orig" \
    "/Applications/Antigravity.app" \
    "/Applications/Antigravity IDE.app.orig" \
    "/Applications/Antigravity IDE.app" \
    "$HOME/Applications/Antigravity.app.orig" \
    "$HOME/Applications/Antigravity.app" \
    "$HOME/Applications/Antigravity IDE.app.orig" \
    "$HOME/Applications/Antigravity IDE.app"; do
    if [[ -d "$cand" ]] && find_ls_in_app "$cand" >/dev/null 2>&1; then
      SRC="$cand"
      break
    fi
  done
  if [[ -z "$SRC" ]]; then
    for cand in \
      "/Applications/Antigravity IDE.app.orig" \
      "/Applications/Antigravity IDE.app" \
      "$HOME/Applications/Antigravity IDE.app.orig" \
      "$HOME/Applications/Antigravity IDE.app"; do
      if [[ -d "$cand" && -f "$cand/Contents/MacOS/Antigravity IDE" ]]; then
        SRC="$cand"
        break
      fi
    done
  fi
  [[ -n "$SRC" ]] || SRC="/Applications/Antigravity.app"
fi

[[ -d "$SRC" ]] || { err_ln "找不到只读官方源应用: $SRC" "Read-only official source app not found: $SRC"; exit 1; }
SRC_LS="$(find_ls_in_app "$SRC" || true)"
if [[ -z "$SRC_LS" ]]; then
  if [[ -f "$SRC/Contents/MacOS/Antigravity IDE" ]]; then
    DELEGATE_ARGS=("$ROOT_DIR/unlock.js" "build-desktop" "--from" "$SRC")
    [[ $STAGE_ONLY -eq 1 ]] && DELEGATE_ARGS+=("--stage-only")
    exec node "${DELEGATE_ARGS[@]}"
  fi
  err_ln "源应用缺少 language_server: $SRC" "Source app is missing language_server: $SRC"
  exit 1
fi

WORK="$(mktemp -d /tmp/ag-region-unlock.XXXXXX)"
if [[ $STAGE_ONLY -eq 0 ]]; then
  trap 'rm -rf "$WORK"' EXIT
fi

STAGE="$WORK/$(basename "$APP")"

msg_ln "==> 只读克隆 $SRC -> $STAGE" "==> Cloning read-only $SRC -> $STAGE"
cp -R -p "$SRC" "$STAGE"
STAGE_LS="$(find_ls_in_app "$STAGE")"

ENT_APP="$WORK/app.entitlements"
ENT_LS="$WORK/ls.entitlements"
codesign -d --entitlements - --xml "$SRC"    2>/dev/null > "$ENT_APP" || true
codesign -d --entitlements - --xml "$SRC_LS" 2>/dev/null > "$ENT_LS"  || true
LS_SIGN_ID="$(codesign -dv "$SRC_LS" 2>&1 | sed -n 's/^Identifier=//p' | head -n 1 | sed -E 's/-[0-9a-fA-F]{40}$//' || true)"
[[ -n "$LS_SIGN_ID" ]] || LS_SIGN_ID="language_server"

[[ -s "$ENT_APP" ]] || printf '%s\n' '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict/></plist>' > "$ENT_APP"
[[ -s "$ENT_LS" ]] || cat <<'PLIST' > "$ENT_LS"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.cs.allow-jit</key><true/>
<key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>
<key>com.apple.security.cs.disable-library-validation</key><true/>
</dict></plist>
PLIST

msg_ln "==> [1/2] 修补桌面端 language_server 地区限制分支" "==> [1/2] Patching desktop language_server region restriction branch"
AG_SUPPRESS_POST_PATCH=1 AG_POST_PATCH_MARKER="" node "$ROOT_DIR/scripts/desktop-unlock.js" --apply "$STAGE_LS"

if [[ $WITH_REMOTE_SSH -eq 1 ]]; then
  msg_ln "==> [可选] 注入 Remote SSH 远端 Linux 地区自动解锁钩子 (app.asar) 并同步 Info.plist 摘要" "==> [Optional] Injecting Remote SSH Linux auto-unlock hook (app.asar) and syncing Info.plist digest"
  ASAR_HASH="$(node "$ROOT_DIR/unlock.js" ssh-asar \
    --src-asar "$SRC/Contents/Resources/app.asar" \
    --dest-asar "$STAGE/Contents/Resources/app.asar" \
    --plist "$STAGE/Contents/Info.plist")"
  echo "    app.asar header SHA-256: $ASAR_HASH"
fi

# 刷新主二进制 inode，避免 macOS cs_blob 缓存旧签名引发 SIGKILL
for exec_name in "Antigravity" "Antigravity IDE"; do
  MAIN_EXEC="$STAGE/Contents/MacOS/$exec_name"
  if [[ -f "$MAIN_EXEC" ]]; then
    cp -p "$MAIN_EXEC" "$MAIN_EXEC.tmp_inode"
    mv -f "$MAIN_EXEC.tmp_inode" "$MAIN_EXEC"
  fi
done

msg_ln "==> [2/2] 重签名并严格校验" "==> [2/2] Re-signing and running strict verification"
if [[ "$SIGN_IDENTITY" == "-" ]]; then
  codesign --force --sign - --identifier "$LS_SIGN_ID" --options runtime --entitlements "$ENT_LS" "$STAGE_LS"
  # 外层应用绝不能加 --options runtime 或 --deep，否则 Library Validation 会拒绝加载 Google 原签的 Electron Framework
  codesign --force --sign - --entitlements "$ENT_APP" "$STAGE"
else
  codesign --force --sign "$SIGN_IDENTITY" --identifier "$LS_SIGN_ID" --timestamp=none --options runtime --entitlements "$ENT_LS" "$STAGE_LS"
  codesign --force --sign "$SIGN_IDENTITY" --timestamp=none --entitlements "$ENT_APP" "$STAGE"
fi

codesign --verify --strict "$STAGE_LS"
codesign --verify --strict "$STAGE"

if [[ $STAGE_ONLY -eq 1 ]]; then
  msg_ln "==> 完成 (--stage-only): $STAGE" "==> Done (--stage-only): $STAGE"
  exit 0
fi

if [[ -e "$APP" || -L "$APP" ]]; then
  node -e '
  const path = require("path");
  const { assertNotOfficialAntigravityApp } = require(path.join(process.argv[1], "lib", "guards.js"));
  assertNotOfficialAntigravityApp(process.argv[2], "overwrite previous copy");
  ' "$ROOT_DIR" "$APP"
  rm -rf "$APP"
fi

mv "$STAGE" "$APP"
xattr -dr com.apple.quarantine "$APP" 2>/dev/null || true
msg_ln "==> 已生成纯净地区解锁桌面副本: $APP" "==> Built clean region-unlocked Desktop copy: $APP"
msg_ln "    原版官方应用保持只读未修改: $SRC" "    Official source app kept read-only and unmodified: $SRC"
node "$ROOT_DIR/lib/post-patch.js"
