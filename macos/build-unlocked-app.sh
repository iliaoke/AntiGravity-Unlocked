#!/bin/bash
# macOS Apple Silicon (ARM64) 桌面端纯净地区解锁副本构建脚本
#
# 仅保留国家/地区限制解锁逻辑，零 UI 注入、零汉化、零监控条、零代理/自动升级改动：
#   1. 只读读取本机 /Applications/Antigravity.app（严禁改动原版包）
#   2. 克隆到独立副本（默认 /Applications/Antigravity-Unlocked.app）
#   3. 对副本内 Contents/Resources/bin/language_server 应用自适应地区解锁补丁
#   4. 可选 --with-remote-ssh：仅在 app.asar 的 dist/remote/bootstrapScript.js 注入
#      远端 Linux language_server 自动地区解锁钩子并同步 ElectronAsarIntegrity（默认完全不动 app.asar）
#   5. 刷新主可执行文件 inode 并完成 codesign 重签与严格校验

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

SRC=""
APP="/Applications/Antigravity-Unlocked.app"
STAGE_ONLY=0
FORCE=1
WITH_REMOTE_SSH=0
SIGN_IDENTITY="-"

usage() {
  cat <<'EOF'
用法: bash macos/build-unlocked-app.sh [选项]

选项:
  --from <path>           指定只读源 Antigravity.app 路径（默认优先 /Applications/Antigravity.app.orig，其次 /Applications/Antigravity.app）
  --app <path>            指定输出独立 .app 路径（默认: /Applications/Antigravity-Unlocked.app；严禁指向官方 Antigravity.app）
  --with-remote-ssh       可选：同时向副本 app.asar 注入 Remote SSH 远端 Linux 自动地区解锁钩子（默认完全不改 app.asar）
  --sign-identity <id>    可选：指定本机代码签名证书名称或 SHA-1（默认使用 ad-hoc 签名 "-"）
  --stage-only            仅在 /tmp 临时目录构建并验签，不写入 /Applications
  --no-overwrite          输出路径已存在时不覆盖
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
      echo "未知参数: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "此脚本仅用于构建 macOS 桌面客户端副本；Linux 环境请使用 node unlock.js cli / vscode 或 python3 python/linux-unlock.py" >&2
  exit 1
fi

command -v node >/dev/null 2>&1 || { echo "缺少 node，请先安装 Node.js" >&2; exit 1; }
command -v codesign >/dev/null 2>&1 || { echo "缺少 codesign (Xcode Command Line Tools)" >&2; exit 1; }

# 严禁将输出目标指向官方 Antigravity.app
node -e '
const path = require("path");
const { assertNotOfficialAntigravityApp } = require(path.join(process.argv[1], "lib", "guards.js"));
assertNotOfficialAntigravityApp(process.argv[2], "写入目标应用");
' "$ROOT_DIR" "$APP"

if [[ $STAGE_ONLY -eq 0 && ( -e "$APP" || -L "$APP" ) && $FORCE -eq 0 ]]; then
  echo "输出路径已存在: $APP （已指定 --no-overwrite）" >&2
  exit 1
fi

if [[ -z "$SRC" ]]; then
  if [[ -d "/Applications/Antigravity.app.orig" ]]; then
    SRC="/Applications/Antigravity.app.orig"
  else
    SRC="/Applications/Antigravity.app"
  fi
fi

[[ -d "$SRC" ]] || { echo "找不到只读官方源应用: $SRC" >&2; exit 1; }
[[ -f "$SRC/Contents/Resources/bin/language_server" ]] || { echo "源应用缺少 Contents/Resources/bin/language_server" >&2; exit 1; }

WORK="$(mktemp -d /tmp/ag-region-unlock.XXXXXX)"
if [[ $STAGE_ONLY -eq 0 ]]; then
  trap 'rm -rf "$WORK"' EXIT
fi

STAGE="$WORK/$(basename "$APP")"
STAGE_LS="$STAGE/Contents/Resources/bin/language_server"
SRC_LS="$SRC/Contents/Resources/bin/language_server"

echo "==> 只读克隆 $SRC -> $STAGE"
cp -R -p "$SRC" "$STAGE"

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

echo "==> [1/2] 修补桌面端 language_server 地区限制分支"
node "$ROOT_DIR/scripts/desktop-unlock.js" --apply "$STAGE_LS"

if [[ $WITH_REMOTE_SSH -eq 1 ]]; then
  command -v python3 >/dev/null 2>&1 || { echo "--with-remote-ssh 需要 python3 更新 Info.plist 摘要" >&2; exit 1; }
  echo "==> [可选] 注入 Remote SSH 远端 Linux 地区自动解锁钩子 (app.asar)"
  ASAR_HASH="$(node "$ROOT_DIR/unlock.js" ssh-asar --src-asar "$SRC/Contents/Resources/app.asar" --dest-asar "$STAGE/Contents/Resources/app.asar")"
  python3 - "$STAGE/Contents/Info.plist" "$ASAR_HASH" <<'PY'
import plistlib, sys
plist_path, new_hash = sys.argv[1], sys.argv[2].strip()
if len(new_hash) != 64:
    sys.exit(f"非法 ASAR 摘要长度: {new_hash}")
with open(plist_path, 'rb') as f:
    plist = plistlib.load(f)
integrity = plist.setdefault('ElectronAsarIntegrity', {})
app_entry = integrity.setdefault('Resources/app.asar', {'algorithm': 'SHA256'})
app_entry['algorithm'] = 'SHA256'
app_entry['hash'] = new_hash
with open(plist_path, 'wb') as f:
    plistlib.dump(plist, f, sort_keys=False)
PY
fi

# 刷新主二进制 inode，避免 Apple Silicon cs_blob 缓存旧签名引发 SIGKILL
MAIN_EXEC="$STAGE/Contents/MacOS/Antigravity"
if [[ -f "$MAIN_EXEC" ]]; then
  cp -p "$MAIN_EXEC" "$MAIN_EXEC.tmp_inode"
  mv -f "$MAIN_EXEC.tmp_inode" "$MAIN_EXEC"
fi

echo "==> [2/2] 重签名并严格校验"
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
  echo "==> 完成 (--stage-only): $STAGE"
  exit 0
fi

if [[ -e "$APP" || -L "$APP" ]]; then
  node -e '
  const path = require("path");
  const { assertNotOfficialAntigravityApp } = require(path.join(process.argv[1], "lib", "guards.js"));
  assertNotOfficialAntigravityApp(process.argv[2], "覆盖旧副本");
  ' "$ROOT_DIR" "$APP"
  rm -rf "$APP"
fi

mv "$STAGE" "$APP"
xattr -dr com.apple.quarantine "$APP" 2>/dev/null || true
echo "==> 已生成纯净地区解锁桌面副本: $APP"
echo "    原版官方应用保持只读未修改: $SRC"
