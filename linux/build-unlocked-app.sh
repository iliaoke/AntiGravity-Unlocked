#!/bin/bash
# Linux (x86-64 & ARM64 ELF64) 桌面端纯净地区解锁独立副本构建脚本（纯 Node.js 驱动）
#
# 机制与 macOS / Windows 11 桌面端完全对齐：
#   1. 只读读取官方安装目录（/opt/Antigravity、/opt/antigravity-ide、/usr/share/antigravity 或自定义 .tar.gz 解压目录）
#   2. 若为内置 language_server 的桌面版（Antigravity App 或 Antigravity IDE <= 2.5.5）：
#      克隆至用户目录独立副本（默认 ~/.local/share/Antigravity-Unlocked）并修补 language_server
#   3. 若为新版独立 Antigravity IDE (>= 2.6.0，不再内置 language_server，改调 ~/.gemini/bin/agy --hub)：
#      无需冗余克隆壳层，自动委托 Node.js 解锁其共享后端 ~/.gemini/bin/agy
#   4. 可选 --with-remote-ssh：向副本 app.asar 的 dist/remote/bootstrapScript.js 注入纯 Node.js 远端自动解锁钩子
#   5. 可选 --create-shortcut：生成 ~/.local/share/applications/antigravity-unlocked.desktop 桌面菜单入口

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

XDG_DATA_BASE="${XDG_DATA_HOME:-$HOME/.local/share}"
SRC=""
APP="$XDG_DATA_BASE/Antigravity-Unlocked"
STAGE_ONLY=0
FORCE=1
WITH_REMOTE_SSH=0
CREATE_SHORTCUT=0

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
用法: bash linux/build-unlocked-app.sh [选项]

选项:
  --from <path>           指定只读源目录（默认自动探测 /opt/Antigravity、/opt/antigravity-ide、/usr/share/antigravity、~/Antigravity-x64 等）
  --app <path>            指定输出独立目录（默认: ~/.local/share/Antigravity-Unlocked；严禁指向官方系统安装目录）
  --with-remote-ssh       可选：同时向副本 resources/app.asar 注入 Remote SSH 远端自动地区解锁钩子
  --create-shortcut       可选：在 ~/.local/share/applications/ 创建 Antigravity Unlocked 桌面启动器 (.desktop)
  --stage-only            仅在临时目录完成构建与校验，不写入最终目录
  --no-overwrite          输出目录已存在时不覆盖
  -h, --help              显示本帮助信息
EOF
  else
    cat <<'EOF'
Usage: bash linux/build-unlocked-app.sh [options]

Options:
  --from <path>           Specify read-only source directory (auto-detects /opt/Antigravity, /opt/antigravity-ide, /usr/share/antigravity, ~/Antigravity-x64, etc.)
  --app <path>            Specify isolated output directory (default: ~/.local/share/Antigravity-Unlocked; never point to official system directories)
  --with-remote-ssh       Optional: inject Remote SSH Linux auto-unlock hook into cloned resources/app.asar
  --create-shortcut       Optional: create Antigravity Unlocked launcher (.desktop) under ~/.local/share/applications/
  --stage-only            Build and verify in a temporary staging directory only without writing final destination
  --no-overwrite          Do not overwrite if output directory already exists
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
    --create-shortcut)
      CREATE_SHORTCUT=1
      shift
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

if ! command -v node >/dev/null 2>&1; then
  err_ln "未检测到 Node.js (node >= 18.18.0)，请先安装 Node.js 运行环境。" "Node.js (node >= 18.18.0) was not detected; please install Node.js first."
  exit 1
fi

find_ls_in_dir() {
  local dir="$1"
  local rel
  for rel in \
    "resources/bin/language_server" \
    "resources/bin/language_server_linux_x64" \
    "resources/bin/language_server_linux_arm64" \
    "resources/bin/language_server_linux" \
    "resources/app/extensions/antigravity/bin/language_server" \
    "resources/app/extensions/antigravity/bin/language_server_linux_x64" \
    "resources/app/extensions/antigravity/bin/language_server_linux_arm64"; do
    if [[ -f "$dir/$rel" ]]; then
      printf '%s\n' "$dir/$rel"
      return 0
    fi
  done
  return 1
}

is_standalone_ide_dir() {
  local dir="$1"
  [[ -f "$dir/antigravity-ide" || -f "$dir/Antigravity-IDE/antigravity-ide" ]]
}

is_official_linux_dir() {
  local target_abs
  target_abs="$(node -e 'const path=require("path"),os=require("os");let p=process.argv[1]||"";if(p==="~")p=os.homedir();else if(p.startsWith("~/"))p=path.join(os.homedir(),p.slice(2));process.stdout.write(path.resolve(p).replace(/\/+$/,"").toLowerCase());' "$1" 2>/dev/null || printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$target_abs" in
    /opt/antigravity|/opt/antigravity/*|/opt/antigravity.orig|/opt/antigravity.orig/*|\
    /opt/antigravity-ide|/opt/antigravity-ide/*|/opt/antigravity-ide.orig|/opt/antigravity-ide.orig/*|\
    "/opt/antigravity ide"|"/opt/antigravity ide/"*|"/opt/antigravity ide.orig"|"/opt/antigravity ide.orig/"*|\
    /usr/share/antigravity|/usr/share/antigravity/*|/usr/share/antigravity.orig|/usr/share/antigravity.orig/*|\
    /usr/share/antigravity-ide|/usr/share/antigravity-ide/*|/usr/share/antigravity-ide.orig|/usr/share/antigravity-ide.orig/*|\
    /usr/lib/antigravity|/usr/lib/antigravity/*|/usr/lib/antigravity.orig|/usr/lib/antigravity.orig/*|\
    /usr/lib/antigravity-ide|/usr/lib/antigravity-ide/*|/usr/lib/antigravity-ide.orig|/usr/lib/antigravity-ide.orig/*)
      return 0
      ;;
  esac
  return 1
}

if is_official_linux_dir "$APP"; then
  err_ln "安全拦截：严禁将输出目录 --app 指向官方系统安装目录 ($APP)" "Safety block: output directory --app must never point to official system installation directory ($APP)"
  exit 1
fi

node -e '
const path = require("path");
const { assertNotOfficialAntigravityApp } = require(path.join(process.argv[1], "lib", "guards.js"));
assertNotOfficialAntigravityApp(process.argv[2], "write target app");
' "$ROOT_DIR" "$APP"

if [[ $STAGE_ONLY -eq 0 && ( -e "$APP" || -L "$APP" ) && $FORCE -eq 0 ]]; then
  err_ln "输出目录已存在: $APP （已指定 --no-overwrite）" "Output directory already exists: $APP (--no-overwrite specified)"
  exit 1
fi

if [[ -z "$SRC" ]]; then
  CANDIDATES=(
    "/opt/Antigravity.orig"
    "/opt/Antigravity"
    "/opt/antigravity.orig"
    "/opt/antigravity"
    "/opt/antigravity-ide.orig"
    "/opt/antigravity-ide"
    "/opt/Antigravity-IDE.orig"
    "/opt/Antigravity-IDE"
    "/opt/Antigravity IDE.orig"
    "/opt/Antigravity IDE"
    "/usr/share/antigravity.orig"
    "/usr/share/antigravity"
    "/usr/share/antigravity-ide.orig"
    "/usr/share/antigravity-ide"
    "/usr/lib/antigravity"
    "/usr/lib/antigravity-ide"
    "$XDG_DATA_BASE/antigravity"
    "$XDG_DATA_BASE/antigravity-ide"
    "$HOME/.local/opt/antigravity/current"
    "$HOME/opt/Antigravity-IDE"
    "$HOME/opt/Antigravity IDE"
    "$HOME/Antigravity-x64"
    "$HOME/Antigravity-arm64"
    "$HOME/Antigravity"
    "$HOME/Antigravity-IDE"
    "$HOME/Antigravity IDE"
  )
  for bin_cmd in antigravity antigravity-ide; do
    if command -v "$bin_cmd" >/dev/null 2>&1; then
      AG_BIN_REAL="$(readlink -f "$(command -v "$bin_cmd")" 2>/dev/null || true)"
      if [[ -n "$AG_BIN_REAL" ]]; then
        AG_BIN_DIR="$(dirname "$AG_BIN_REAL")"
        if [[ "$AG_BIN_DIR" != "/usr/bin" && "$AG_BIN_DIR" != "/usr/local/bin" && "$AG_BIN_DIR" != "/bin" ]]; then
          CANDIDATES+=("$AG_BIN_DIR")
        fi
      fi
    fi
  done
  APP_REAL="$(readlink -f "$APP" 2>/dev/null || printf '%s' "$APP")"
  for cand in "${CANDIDATES[@]}"; do
    [[ -d "$cand" ]] || continue
    CAND_REAL="$(readlink -f "$cand" 2>/dev/null || printf '%s' "$cand")"
    [[ "$CAND_REAL" != "$APP_REAL" ]] || continue
    if find_ls_in_dir "$cand" >/dev/null 2>&1; then
      SRC="$cand"
      break
    fi
  done
  if [[ -z "$SRC" ]]; then
    for cand in "${CANDIDATES[@]}"; do
      [[ -d "$cand" ]] || continue
      CAND_REAL="$(readlink -f "$cand" 2>/dev/null || printf '%s' "$cand")"
      [[ "$CAND_REAL" != "$APP_REAL" ]] || continue
      if is_standalone_ide_dir "$cand"; then
        SRC="$cand"
        break
      fi
    done
  fi
fi

[[ -n "$SRC" && -d "$SRC" ]] || {
  err_ln "未找到官方 Linux Antigravity 桌面安装或解压目录，请通过 --from <path> 指定。" "Official Linux Antigravity Desktop installation or extracted directory not found; specify via --from <path>."
  exit 1
}
SRC_LS="$(find_ls_in_dir "$SRC" || true)"
if [[ -z "$SRC_LS" ]]; then
  if is_standalone_ide_dir "$SRC"; then
    DELEGATE_ARGS=("$ROOT_DIR/unlock.js" "build-desktop" "--from" "$SRC")
    [[ $STAGE_ONLY -eq 1 ]] && DELEGATE_ARGS+=("--stage-only")
    exec node "${DELEGATE_ARGS[@]}"
  fi
  err_ln "源目录缺少 resources/bin/language_server: $SRC" "Source directory is missing resources/bin/language_server: $SRC"
  exit 1
fi

if [[ $STAGE_ONLY -eq 0 ]]; then
  mkdir -p "$(dirname "$APP")"
  WORK="$(mktemp -d "$(dirname "$APP")/.ag-linux-stage.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
else
  WORK="$(mktemp -d /tmp/ag-linux-stage.XXXXXX)"
fi

STAGE="$WORK/$(basename "$APP")"
msg_ln "==> 只读克隆 $SRC -> $STAGE" "==> Cloning read-only $SRC -> $STAGE"
cp -a "$SRC" "$STAGE"

# 非 root 用户克隆时无法保留 chrome-sandbox 的 root:4755 SUID 位；
# 移除失配的 chrome-sandbox 让 Electron 自动切换至 Linux 内核非特权 userns 沙箱，避免启动报 SUID 配置错误。
if [[ "$(id -u)" -ne 0 && -f "$STAGE/chrome-sandbox" ]]; then
  rm -f "$STAGE/chrome-sandbox"
fi

STAGE_LS="$(find_ls_in_dir "$STAGE")"
chmod u+w "$STAGE_LS" 2>/dev/null || true

msg_ln "==> [1/2] 修补 Linux 桌面端 language_server (ELF64) 地区限制分支" "==> [1/2] Patching Linux desktop language_server (ELF64) region restriction branch"
AG_SUPPRESS_POST_PATCH=1 AG_POST_PATCH_MARKER="" node "$ROOT_DIR/unlock.js" desktop --apply "$STAGE_LS"

if [[ $WITH_REMOTE_SSH -eq 1 ]]; then
  SRC_ASAR="$SRC/resources/app.asar"
  STAGE_ASAR="$STAGE/resources/app.asar"
  [[ -f "$SRC_ASAR" ]] || {
    err_ln "未找到源 ASAR 文件: $SRC_ASAR" "Source ASAR file not found: $SRC_ASAR"
    exit 1
  }
  msg_ln "==> [可选] 注入 Remote SSH 远端 Linux 自动地区解锁钩子 (resources/app.asar)" "==> [Optional] Injecting Remote SSH Linux auto-unlock hook (resources/app.asar)"
  ASAR_HASH="$(node "$ROOT_DIR/unlock.js" ssh-asar --src-asar "$SRC_ASAR" --dest-asar "$STAGE_ASAR")"
  echo "    app.asar header SHA-256: $ASAR_HASH"
fi

msg_ln "==> [2/2] 校验修补后的桌面端 ELF64 状态" "==> [2/2] Verifying patched desktop ELF64 status"
node "$ROOT_DIR/unlock.js" desktop --analyze "$STAGE_LS"

if [[ $STAGE_ONLY -eq 1 ]]; then
  msg_ln "==> 完成 (--stage-only): $STAGE" "==> Done (--stage-only): $STAGE"
  exit 0
fi

if [[ -e "$APP" || -L "$APP" ]]; then
  if is_official_linux_dir "$APP"; then
    err_ln "安全拦截：拒绝覆盖官方系统目录: $APP" "Safety block: refusing to overwrite official system directory: $APP"
    exit 1
  fi
  chmod -R u+w "$APP" 2>/dev/null || true
  rm -rf "$APP"
fi

mv "$STAGE" "$APP"

MAIN_ENTRY=""
if [[ -f "$APP/antigravity" ]]; then
  MAIN_ENTRY="$APP/antigravity"
elif [[ -f "$APP/antigravity-ide" ]]; then
  MAIN_ENTRY="$APP/antigravity-ide"
fi

if [[ $CREATE_SHORTCUT -eq 1 && -n "$MAIN_ENTRY" ]]; then
  DESKTOP_ENTRY_DIR="$XDG_DATA_BASE/applications"
  mkdir -p "$DESKTOP_ENTRY_DIR"
  DESKTOP_FILE="$DESKTOP_ENTRY_DIR/antigravity-unlocked.desktop"
  ICON_PATH="$APP/resources/app/resources/linux/code.png"
  [[ -f "$ICON_PATH" ]] || ICON_PATH="$APP/resources/app/out/media/code-icon.svg"
  [[ -f "$ICON_PATH" ]] || ICON_PATH="antigravity"
  cat > "$DESKTOP_FILE" <<DESKTOP
[Desktop Entry]
Name=Antigravity Unlocked
Comment=Google Antigravity Desktop (Region Unlocked Copy)
Exec="$MAIN_ENTRY" %F
Icon=$ICON_PATH
Terminal=false
Type=Application
Categories=Development;IDE;
StartupWMClass=Antigravity
DESKTOP
  chmod 0644 "$DESKTOP_FILE"
  msg_ln "==> 已创建桌面应用启动器: $DESKTOP_FILE" "==> Created desktop application launcher: $DESKTOP_FILE"
fi

msg_ln "==> 已生成 Linux 纯净地区解锁桌面副本: $APP" "==> Built clean region-unlocked Linux Desktop copy: $APP"
if [[ -n "$MAIN_ENTRY" ]]; then
  msg_ln "    启动入口: $MAIN_ENTRY" "    Entry executable: $MAIN_ENTRY"
fi
msg_ln "    原版目录保持只读未修改: $SRC" "    Official source directory kept read-only and unmodified: $SRC"
node "$ROOT_DIR/lib/post-patch.js"
