#!/bin/bash
# Linux (x86-64 & ARM64 ELF64) 桌面端纯净地区解锁独立副本构建脚本
#
# 机制与 macOS / Windows 11 桌面端完全对齐：
#   1. 只读读取官方安装目录（/opt/Antigravity、/usr/share/antigravity 或自定义 .tar.gz 解压目录）
#   2. 克隆至用户目录独立副本（默认 ~/.local/share/Antigravity-Unlocked，无需 sudo，不破坏系统包管理器）
#   3. 对副本内 resources/bin/language_server 应用自适应 ELF64 地区解锁补丁（支持 Node.js 或纯 Python 3）
#   4. 可选 --with-remote-ssh：向副本 app.asar 的 dist/remote/bootstrapScript.js 注入远端自动解锁钩子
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

usage() {
  cat <<'EOF'
用法: bash linux/build-unlocked-app.sh [选项]

选项:
  --from <path>           指定只读源目录（默认自动探测 /opt/Antigravity、/usr/share/antigravity、~/Antigravity-x64 等）
  --app <path>            指定输出独立目录（默认: ~/.local/share/Antigravity-Unlocked；严禁指向官方系统安装目录）
  --with-remote-ssh       可选：同时向副本 resources/app.asar 注入 Remote SSH 远端自动地区解锁钩子（需 Node.js）
  --create-shortcut       可选：在 ~/.local/share/applications/ 创建 Antigravity Unlocked 桌面启动器 (.desktop)
  --stage-only            仅在临时目录完成构建与校验，不写入最终目录
  --no-overwrite          输出目录已存在时不覆盖
  -h, --help              显示本帮助信息
EOF
}

require_arg() {
  if [[ $# -lt 2 || -z "${2:-}" ]]; then
    echo "选项 $1 需要提供参数值" >&2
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
      echo "未知参数: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

HAS_NODE=0
HAS_PY3=0
command -v node >/dev/null 2>&1 && HAS_NODE=1
command -v python3 >/dev/null 2>&1 && HAS_PY3=1

if [[ $HAS_NODE -eq 0 && $HAS_PY3 -eq 0 ]]; then
  echo "未检测到 Node.js (node) 或 Python 3 (python3)，请先安装其中任意一个运行环境。" >&2
  exit 1
fi

if [[ $WITH_REMOTE_SSH -eq 1 && $HAS_NODE -eq 0 ]]; then
  echo "--with-remote-ssh 需要安装 Node.js 环境以重打包 resources/app.asar。" >&2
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

is_official_linux_dir() {
  local target_abs
  target_abs="$(python3 -c 'import os,sys; print(os.path.abspath(os.path.expanduser(sys.argv[1])).rstrip("/").lower())' "$1" 2>/dev/null || printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "$target_abs" in
    /opt/antigravity|/opt/antigravity/*|/opt/antigravity.orig|/opt/antigravity.orig/*|\
    /usr/share/antigravity|/usr/share/antigravity/*|/usr/share/antigravity.orig|/usr/share/antigravity.orig/*|\
    /usr/lib/antigravity|/usr/lib/antigravity/*|/usr/lib/antigravity.orig|/usr/lib/antigravity.orig/*)
      return 0
      ;;
  esac
  return 1
}

if is_official_linux_dir "$APP"; then
  echo "安全拦截：严禁将输出目录 --app 指向官方系统安装目录 ($APP)" >&2
  exit 1
fi

if [[ $HAS_NODE -eq 1 ]]; then
  node -e '
  const path = require("path");
  const { assertNotOfficialAntigravityApp } = require(path.join(process.argv[1], "lib", "guards.js"));
  assertNotOfficialAntigravityApp(process.argv[2], "写入目标应用");
  ' "$ROOT_DIR" "$APP"
fi

if [[ $STAGE_ONLY -eq 0 && ( -e "$APP" || -L "$APP" ) && $FORCE -eq 0 ]]; then
  echo "输出目录已存在: $APP （已指定 --no-overwrite）" >&2
  exit 1
fi

if [[ -z "$SRC" ]]; then
  CANDIDATES=(
    "/opt/Antigravity.orig"
    "/opt/Antigravity"
    "/opt/antigravity.orig"
    "/opt/antigravity"
    "/usr/share/antigravity.orig"
    "/usr/share/antigravity"
    "/usr/lib/antigravity"
    "$XDG_DATA_BASE/antigravity"
    "$HOME/.local/opt/antigravity/current"
    "$HOME/Antigravity-x64"
    "$HOME/Antigravity-arm64"
    "$HOME/Antigravity"
  )
  if command -v antigravity >/dev/null 2>&1; then
    AG_BIN_REAL="$(readlink -f "$(command -v antigravity)" 2>/dev/null || true)"
    if [[ -n "$AG_BIN_REAL" ]]; then
      CANDIDATES+=("$(dirname "$AG_BIN_REAL")")
    fi
  fi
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
fi

[[ -n "$SRC" && -d "$SRC" ]] || { echo "未找到官方 Linux Antigravity 桌面安装或解压目录，请通过 --from <path> 指定。" >&2; exit 1; }
SRC_LS="$(find_ls_in_dir "$SRC" || true)"
[[ -n "$SRC_LS" ]] || { echo "源目录缺少 resources/bin/language_server: $SRC" >&2; exit 1; }

if [[ $STAGE_ONLY -eq 0 ]]; then
  mkdir -p "$(dirname "$APP")"
  WORK="$(mktemp -d "$(dirname "$APP")/.ag-linux-stage.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
else
  WORK="$(mktemp -d /tmp/ag-linux-stage.XXXXXX)"
fi

STAGE="$WORK/$(basename "$APP")"
echo "==> 只读克隆 $SRC -> $STAGE"
cp -a "$SRC" "$STAGE"

# 非 root 用户克隆时无法保留 chrome-sandbox 的 root:4755 SUID 位；
# 移除失配的 chrome-sandbox 让 Electron 自动切换至 Linux 内核非特权 userns 沙箱，避免启动报 SUID 配置错误。
if [[ "$(id -u)" -ne 0 && -f "$STAGE/chrome-sandbox" ]]; then
  rm -f "$STAGE/chrome-sandbox"
fi

STAGE_LS="$(find_ls_in_dir "$STAGE")"
chmod u+w "$STAGE_LS" 2>/dev/null || true

echo "==> [1/2] 修补 Linux 桌面端 language_server (ELF64) 地区限制分支"
if [[ $HAS_NODE -eq 1 ]]; then
  node "$ROOT_DIR/unlock.js" desktop --apply "$STAGE_LS"
else
  python3 "$ROOT_DIR/python/agy-patch.py" --binary "$STAGE_LS" --in-place
fi

if [[ $WITH_REMOTE_SSH -eq 1 ]]; then
  SRC_ASAR="$SRC/resources/app.asar"
  STAGE_ASAR="$STAGE/resources/app.asar"
  [[ -f "$SRC_ASAR" ]] || { echo "未找到源 ASAR 文件: $SRC_ASAR" >&2; exit 1; }
  echo "==> [可选] 注入 Remote SSH 远端 Linux 自动地区解锁钩子 (resources/app.asar)"
  ASAR_HASH="$(node "$ROOT_DIR/unlock.js" ssh-asar --src-asar "$SRC_ASAR" --dest-asar "$STAGE_ASAR")"
  echo "    app.asar header SHA-256: $ASAR_HASH"
fi

echo "==> [2/2] 校验修补后的桌面端 ELF64 状态"
if [[ $HAS_NODE -eq 1 ]]; then
  node "$ROOT_DIR/unlock.js" desktop --analyze "$STAGE_LS"
else
  python3 "$ROOT_DIR/python/linux-unlock.py" status --binary "$STAGE_LS"
fi

if [[ $STAGE_ONLY -eq 1 ]]; then
  echo "==> 完成 (--stage-only): $STAGE"
  exit 0
fi

if [[ -e "$APP" || -L "$APP" ]]; then
  if is_official_linux_dir "$APP"; then
    echo "安全拦截：拒绝覆盖官方系统目录: $APP" >&2
    exit 1
  fi
  rm -rf "$APP"
fi

mv "$STAGE" "$APP"

if [[ $CREATE_SHORTCUT -eq 1 && -f "$APP/antigravity" ]]; then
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
Exec="$APP/antigravity" %F
Icon=$ICON_PATH
Terminal=false
Type=Application
Categories=Development;IDE;
StartupWMClass=Antigravity
DESKTOP
  chmod 0644 "$DESKTOP_FILE"
  echo "==> 已创建桌面应用启动器: $DESKTOP_FILE"
fi

echo "==> 已生成 Linux 纯净地区解锁桌面副本: $APP"
if [[ -f "$APP/antigravity" ]]; then
  echo "    启动入口: $APP/antigravity"
fi
echo "    原版目录保持只读未修改: $SRC"
