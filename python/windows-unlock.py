#!/usr/bin/env python3
"""windows-unlock — Windows 11 端 Antigravity 全客户端 (桌面克隆版 / agy CLI / VSCode 扩展后端) 独立地区解锁工具。

不依赖 Node.js 或任何第三方包（仅使用 Python 3 标准库），功能与 linux-unlock.py 对齐：
  - python python/windows-unlock.py [status]                       # 只读检查各客户端状态
  - python python/windows-unlock.py patch [--dry-run]              # 备份并解锁 agy CLI、VSCode 扩展及桌面克隆版
  - python python/windows-unlock.py build-desktop [--from] [--app] # 只读克隆官方桌面端并生成独立解锁副本
  - python python/windows-unlock.py restore [--force]              # 从备份清单还原
  - python python/windows-unlock.py install-task                   # 注册 Windows 计划任务（客户端自更新后自动重打）
  - python python/windows-unlock.py uninstall-task
  - python python/windows-unlock.py task-status
"""

import argparse
import glob as _glob
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

TOOL_VERSION = "1.0.0"
TASK_NAME = "AntigravityRegionUnlock"

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location("_agy_patch", os.path.join(_HERE, "agy-patch.py"))
_AGY = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_AGY)

PatchError = _AGY.PatchError
REGION_FUNCS = _AGY.REGION_FUNCS


def home_dir():
    return os.path.expanduser("~")


def local_app_data_dir():
    return os.environ.get("LOCALAPPDATA") or os.path.join(home_dir(), "AppData", "Local")


def state_dir():
    override = os.environ.get("AG_REGION_WINDOWS_STATE_DIR") or os.environ.get("AG_REGION_UNLOCK_STATE_DIR")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return os.path.join(local_app_data_dir(), "antigravity-region-unlock")


def backup_dir():
    return os.path.join(state_dir(), "backups")


def manifest_path():
    return os.path.join(backup_dir(), "manifest.json")


def is_pe64_file(path):
    try:
        if not os.path.isfile(path) or os.path.getsize(path) < 0x100:
            return False
        with open(path, "rb") as fh:
            head = fh.read(65536)
        _AGY._pe_container(head)
        return True
    except (OSError, PatchError):
        return False


def analyze_pe_bytes(data):
    sha = hashlib.sha256(data).hexdigest()
    try:
        container = _AGY._pe_container(data)
    except PatchError as exc:
        return {"ok": False, "status": "unsupported", "format": None, "arch": None, "sha256": sha, "error": str(exc)}

    try:
        funcs, _go_tva, _go_toff, source, nfunc = _AGY.build_functions(data, container)
    except PatchError as exc:
        return {
            "ok": False,
            "status": "pclntab_missing",
            "format": "PE",
            "arch": container["arch"],
            "sha256": sha,
            "error": str(exc),
        }

    present = [(sym, funcs[sym]) for sym in REGION_FUNCS if sym in funcs]
    if not present:
        return {
            "ok": False,
            "status": "symbol_missing",
            "format": "PE",
            "arch": container["arch"],
            "sha256": sha,
            "error": f"{' / '.join(REGION_FUNCS)} 不在符号表中",
        }

    hits = []
    for sym, fn in present:
        fn_s = max(container["text_off"], fn["fn_start"])
        fn_e = min(len(data), fn["fn_end"])
        if fn_e <= fn_s + 24:
            continue
        res = (
            _AGY.analyze_region_a64(data, fn_s, fn_e)
            if container["arch"] == "arm64"
            else _AGY.analyze_region_x64(data, fn_s, fn_e)
        )
        if res is not None:
            hits.append((sym, fn, res))

    if len(hits) == 0:
        fn0 = present[0][1]
        return {
            "ok": False,
            "status": "pattern_missing",
            "format": "PE",
            "arch": container["arch"],
            "sha256": sha,
            "fn_name": fn0["name"],
            "go_text_source": source,
            "total_symbols": nfunc,
            "error": "未找到唯一的 free-tier 地区限制分支",
        }
    if len(hits) > 1:
        names = ", ".join(item[1]["name"] for item in hits)
        return {
            "ok": False,
            "status": "ambiguous",
            "format": "PE",
            "arch": container["arch"],
            "sha256": sha,
            "error": f"在多个候选函数 ({names}) 中同时命中限制分支，为安全起见停止处理",
        }

    _sym, fn, (bo, st, pbytes) = hits[0]
    return {
        "ok": True,
        "status": st,
        "format": "PE",
        "arch": container["arch"],
        "sha256": sha,
        "fn_name": fn["name"],
        "fn_start": fn["fn_start"],
        "fn_end": fn["fn_end"],
        "fn_va": fn["fn_va"],
        "branch_offset": bo,
        "current_bytes": bytes(data[bo:bo + len(pbytes)]),
        "patched_bytes": bytes(pbytes),
        "go_text_source": source,
        "total_symbols": nfunc,
    }


def apply_pe_patch(data):
    """Mutate bytearray in-place; return (changed, before, after)."""
    before = analyze_pe_bytes(bytes(data))
    if not before.get("ok") or before.get("status") != "unpatched":
        return False, before, before

    container = _AGY._pe_container(bytes(data))
    off = before["branch_offset"]
    pbytes = before["patched_bytes"]
    data[off:off + len(pbytes)] = pbytes
    _AGY.finalize_pe_image(data, container)

    after = analyze_pe_bytes(bytes(data))
    if not after.get("ok") or after.get("status") != "patched" or after.get("branch_offset") != off:
        raise PatchError("PE 补丁内存回读校验失败")
    return True, before, after


def agy_candidates():
    home = home_dir()
    local_base = local_app_data_dir()
    out = []
    if os.environ.get("AGY_CLI_BIN"):
        out.append(os.environ["AGY_CLI_BIN"])
    out.extend([
        os.path.join(local_base, "agy", "bin", "agy.exe"),
        os.path.join(local_base, "Programs", "agy", "bin", "agy.exe"),
        os.path.join(local_base, "antigravity", "bin", "agy.exe"),
        os.path.join(home, ".local", "bin", "agy.exe"),
        os.path.join(home, ".antigravity", "antigravity", "bin", "agy.exe"),
        os.path.join(home, ".antigravity", "bin", "agy.exe"),
        os.path.join(home, "bin", "agy.exe"),
    ])
    which = shutil.which("agy.exe") or shutil.which("agy")
    if which:
        out.append(which)
    return out


def vscode_candidates():
    return [os.path.join(home_dir(), ".gemini", "bin", "agy.exe")]


def resolve_desktop_ls_in_dir(app_dir):
    for rel in (
        os.path.join("resources", "bin", "language_server.exe"),
        os.path.join("resources", "bin", "language_server_windows_x64.exe"),
        os.path.join("resources", "bin", "language_server_windows_arm64.exe"),
        os.path.join("resources", "app", "extensions", "antigravity", "bin", "language_server.exe"),
        os.path.join("resources", "app", "extensions", "antigravity", "bin", "language_server_windows_x64.exe"),
        os.path.join("resources", "app", "extensions", "antigravity", "bin", "language_server_windows_arm64.exe"),
    ):
        cand = os.path.join(app_dir, rel)
        if os.path.isfile(cand):
            return cand
    return None


def desktop_clone_candidates():
    clone_dir = os.path.join(local_app_data_dir(), "Programs", "Antigravity-Unlocked")
    hit = resolve_desktop_ls_in_dir(clone_dir)
    return [hit] if hit else []


def dedupe_paths(paths):
    seen = set()
    out = []
    for p in paths:
        if not p:
            continue
        absp = os.path.abspath(os.path.expanduser(p))
        real = os.path.normcase(os.path.realpath(absp))
        if real in seen:
            continue
        seen.add(real)
        out.append(absp)
    return out


def classify_target_kind(path):
    norm = path.replace("\\", "/").lower()
    base = os.path.basename(norm)
    if "/.gemini/bin/" in norm and base in ("agy.exe", "agy"):
        return "vscode-agy"
    if "language_server" in base:
        return "desktop-ls"
    if base in ("agy.exe", "agy"):
        return "agy"
    return "binary"


def discover_targets(args):
    explicit = list(args.binary or [])
    globs = list(args.glob or [])
    paths = []
    if explicit:
        for item in explicit:
            expanded = os.path.abspath(os.path.expanduser(item))
            if os.path.isdir(expanded):
                ls_hit = resolve_desktop_ls_in_dir(expanded)
                paths.append(ls_hit or os.path.join(expanded, "resources", "bin", "language_server.exe"))
            else:
                paths.append(expanded)
    if globs:
        for pattern in globs:
            paths.extend(sorted(_glob.glob(os.path.expanduser(pattern))))
    if not explicit and not globs:
        if not args.no_cli:
            paths.extend(agy_candidates())
        if not args.no_vscode:
            paths.extend(vscode_candidates())
        if not args.no_desktop:
            paths.extend(desktop_clone_candidates())

    targets = []
    for path in dedupe_paths(paths):
        entry = {
            "kind": classify_target_kind(path),
            "path": path,
            "real_path": os.path.realpath(path),
            "exists": os.path.exists(path),
        }
        if _AGY.is_official_antigravity_path(path):
            entry["error"] = "拒绝直接修改官方 Antigravity 桌面目录（请使用 build-desktop 构建独立副本）"
            targets.append(entry)
            continue
        if not entry["exists"]:
            if explicit:
                entry["error"] = "文件不存在"
                targets.append(entry)
            continue
        if not is_pe64_file(entry["real_path"]):
            if explicit:
                entry["error"] = "不是有效的 Windows 64-bit PE32+ 可执行文件"
                targets.append(entry)
            continue
        targets.append(entry)
    return targets


def running_pids(real_paths):
    hits = {}
    if not real_paths or os.name != "nt":
        return hits
    norm_map = {os.path.normcase(p): p for p in real_paths}
    try:
        ps_cmd = (
            "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | "
            "Where-Object { $_.ExecutablePath } | "
            "ForEach-Object { \"$($_.ProcessId)|$($_.ExecutablePath)\" }"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=8,
        )
        for line in (res.stdout or "").splitlines():
            if "|" not in line:
                continue
            pid_str, exe_path = line.split("|", 1)
            pid_str = pid_str.strip()
            key = os.path.normcase(exe_path.strip())
            if pid_str.isdigit() and key in norm_map:
                hits.setdefault(norm_map[key], []).append(int(pid_str))
    except (OSError, subprocess.SubprocessError):
        pass
    return hits


def read_target(entry):
    path = entry["real_path"]
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        entry["error"] = f"读取失败: {exc}"
        entry["status"] = "error"
        return None
    analysis = analyze_pe_bytes(data)
    entry.update({
        "format": analysis.get("format"),
        "arch": analysis.get("arch"),
        "status": analysis.get("status", "error"),
        "sha256": analysis.get("sha256"),
        "analysis": analysis,
    })
    if analysis.get("error"):
        entry["error"] = analysis["error"]
    return data


def load_manifest():
    path = manifest_path()
    if not os.path.exists(path):
        return {"version": 1, "entries": {}}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            raise ValueError("bad manifest shape")
        return data
    except (OSError, ValueError):
        return {"version": 1, "entries": {}}


def save_manifest(manifest):
    os.makedirs(backup_dir(), exist_ok=True)
    tmp = manifest_path() + f".tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, manifest_path())


def atomic_write(path, data):
    _AGY.assert_not_official_antigravity(path)
    directory = os.path.dirname(path) or "."
    try:
        st = os.stat(path)
        if os.name == "nt" and not (st.st_mode & stat.S_IWRITE):
            os.chmod(path, st.st_mode | stat.S_IWRITE)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.region.", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except PermissionError as exc:
        raise PatchError(f"写入失败 ({exc})：目标进程可能正在运行并被 Windows 锁定，请先退出相关进程后重试") from exc
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def make_backup(real_path, original_sha):
    os.makedirs(backup_dir(), exist_ok=True)
    name = f"{os.path.basename(real_path)}.{original_sha[:12]}.orig"
    dest = os.path.join(backup_dir(), name)
    if os.path.exists(dest):
        with open(dest, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() == original_sha:
                return dest
        raise PatchError(f"备份文件已存在但内容不匹配: {dest}")
    shutil.copy2(real_path, dest)
    return dest


def json_safe(value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {k: json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    return value


def summarize(targets):
    summary = {"total": len(targets), "patched": 0, "unpatched": 0, "failed": 0}
    for t in targets:
        st = t.get("status")
        if st == "patched":
            summary["patched"] += 1
        elif st == "unpatched":
            summary["unpatched"] += 1
        else:
            summary["failed"] += 1
    return summary


def cmd_status(args):
    targets = discover_targets(args)
    for entry in targets:
        if entry.get("exists") and "error" not in entry:
            read_target(entry)
    pids = running_pids({t["real_path"] for t in targets if t.get("exists")})
    for entry in targets:
        entry["running_pids"] = pids.get(entry["real_path"], [])

    if args.json:
        print(
            json.dumps(
                json_safe({"ok": True, "state_dir": state_dir(), "targets": targets, "summary": summarize(targets)}),
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"windows-unlock v{TOOL_VERSION}  state={state_dir()}")
        if not targets:
            print("未发现已安装的 agy.exe / VSCode agy.exe / 桌面克隆版；可用 build-desktop 构建桌面副本或用 --binary 指定目标。")
        for entry in targets:
            meta = f"{entry.get('format') or '?'} {entry.get('arch') or '?'}"
            status = entry.get("status") or ("missing" if not entry.get("exists") else "error")
            print(f"[{entry['kind']}] {entry['path']}")
            line = f"  {meta}  {status}"
            if entry.get("sha256"):
                line += f"  sha256={entry['sha256'][:12]}"
            if entry.get("running_pids"):
                line += "  running=" + ",".join(str(p) for p in entry["running_pids"])
            print(line)
            if entry.get("error") and status not in ("unpatched", "patched"):
                print(f"  reason: {entry['error']}")

    summary = summarize(targets)
    return 0 if targets and summary["unpatched"] == 0 and summary["failed"] == 0 else 1


def cmd_patch(args):
    targets = discover_targets(args)
    manifest = load_manifest()
    results = []
    failed = 0
    quiet = args.quiet or args.json

    for entry in targets:
        if entry.get("error"):
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": "error", "error": entry["error"]})
            if not quiet:
                print(f"[failed]  {entry['path']}  {entry['error']}", file=sys.stderr)
            continue

        data = read_target(entry)
        if data is None:
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": "error", "error": entry.get("error")})
            continue

        status = entry.get("status")
        if status == "patched":
            results.append({"path": entry["path"], "ok": True, "status": "patched", "changed": False, "sha256": entry.get("sha256")})
            if not quiet:
                print(f"[skip]    {entry['path']} 已处于解锁状态")
            continue
        if status != "unpatched":
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": status, "error": entry.get("error")})
            if not quiet:
                print(f"[failed]  {entry['path']}  {entry.get('error') or status}", file=sys.stderr)
            continue

        original_sha = entry["sha256"]
        buf = bytearray(data)
        try:
            changed, before, analysis = apply_pe_patch(buf)
        except PatchError as exc:
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": "patch_failed", "error": str(exc)})
            if not quiet:
                print(f"[failed]  {entry['path']}  {exc}", file=sys.stderr)
            continue

        if args.dry_run:
            results.append({
                "path": entry["path"],
                "ok": True,
                "status": "would_patch",
                "changed": changed,
                "branch_offset": before.get("branch_offset"),
                "current_bytes": before.get("current_bytes", b"").hex(),
                "patched_bytes": before.get("patched_bytes", b"").hex(),
            })
            if not quiet:
                print(
                    f"[dry-run] {entry['path']}  {before.get('current_bytes', b'').hex()} -> "
                    f"{before.get('patched_bytes', b'').hex()} @ 0x{before['branch_offset']:x}"
                )
            continue

        try:
            backup = make_backup(entry["real_path"], original_sha)
            atomic_write(entry["real_path"], buf)
        except (OSError, PatchError) as exc:
            failed += 1
            results.append({"path": entry["path"], "ok": False, "status": "write_failed", "error": str(exc)})
            if not quiet:
                print(f"[failed]  {entry['path']}  {exc}", file=sys.stderr)
            continue

        patched_sha = hashlib.sha256(bytes(buf)).hexdigest()
        manifest["entries"][os.path.normcase(entry["real_path"])] = {
            "target_path": entry["real_path"],
            "backup": backup,
            "original_sha256": original_sha,
            "patched_sha256": patched_sha,
            "patched_at": datetime.now(timezone.utc).isoformat(),
            "format": analysis.get("format"),
            "arch": analysis.get("arch"),
            "fn_name": analysis.get("fn_name"),
        }
        save_manifest(manifest)

        results.append({
            "path": entry["path"],
            "ok": True,
            "status": "patched",
            "changed": True,
            "backup": backup,
            "before_sha256": original_sha,
            "after_sha256": patched_sha,
            "branch_offset": analysis.get("branch_offset"),
        })
        if not quiet:
            print(f"[patched] {entry['path']}  backup={backup}")

    if args.json:
        print(json.dumps(json_safe({"ok": failed == 0, "results": results}), ensure_ascii=False, indent=2))
    return 0 if failed == 0 else 1


def detect_official_windows_desktop_dir():
    cands = []
    local_base = local_app_data_dir()
    cands.extend([
        os.path.join(local_base, "Programs", "Antigravity.orig"),
        os.path.join(local_base, "Programs", "Antigravity"),
        os.path.join(local_base, "Programs", "antigravity"),
    ])
    for env_key in ("PROGRAMFILES", "PROGRAMFILES(X86)"):
        if os.environ.get(env_key):
            cands.append(os.path.join(os.environ[env_key], "Antigravity.orig"))
            cands.append(os.path.join(os.environ[env_key], "Antigravity"))
    for c in cands:
        if os.path.isdir(c) and resolve_desktop_ls_in_dir(c):
            return os.path.abspath(c)
    return None


def cmd_build_desktop(args):
    src_dir = os.path.abspath(os.path.expanduser(args.src)) if args.src else detect_official_windows_desktop_dir()
    if not src_dir or not os.path.isdir(src_dir):
        raise PatchError("未找到官方 Antigravity 桌面目录，请通过 --from <path> 指定")

    src_ls = resolve_desktop_ls_in_dir(src_dir)
    if not src_ls:
        raise PatchError(f"源目录中未找到 language_server.exe: {src_dir}")

    dest_dir = (
        os.path.abspath(os.path.expanduser(args.app))
        if args.app
        else os.path.join(local_app_data_dir(), "Programs", "Antigravity-Unlocked")
    )
    _AGY.assert_not_official_antigravity(dest_dir)

    if os.path.exists(dest_dir) and args.no_overwrite:
        raise PatchError(f"目标目录已存在且指定了 --no-overwrite: {dest_dir}")

    parent_dir = os.path.dirname(dest_dir) or "."
    os.makedirs(parent_dir, exist_ok=True)
    stage_root = tempfile.mkdtemp(prefix="ag-win-clone-", dir=parent_dir)
    stage_app = os.path.join(stage_root, os.path.basename(dest_dir))
    try:
        shutil.copytree(src_dir, stage_app, symlinks=False)
        stage_ls = resolve_desktop_ls_in_dir(stage_app)
        if not stage_ls:
            raise PatchError("克隆副本中缺少 language_server.exe")
        with open(stage_ls, "rb") as fh:
            buf = bytearray(fh.read())
        changed, _before, after = apply_pe_patch(buf)
        if changed:
            atomic_write(stage_ls, buf)
        def _on_rm_err(func, fpath, _exc_info):
            try:
                os.chmod(fpath, stat.S_IWRITE)
                func(fpath)
            except OSError:
                pass

        if os.path.exists(dest_dir):
            shutil.rmtree(dest_dir, onerror=_on_rm_err)
        os.replace(stage_app, dest_dir)
    finally:
        if os.path.exists(stage_root):
            shutil.rmtree(stage_root, ignore_errors=True)

    final_ls = resolve_desktop_ls_in_dir(dest_dir)
    if args.json:
        print(json.dumps({
            "ok": True,
            "source_dir": src_dir,
            "app_dir": dest_dir,
            "language_server": final_ls,
            "arch": after.get("arch"),
            "status": after.get("status"),
        }, ensure_ascii=False, indent=2))
    else:
        print(f"[built]   {dest_dir}")
        print(f"  source (read-only): {src_dir}")
        print(f"  patched LS:         {final_ls} ({after.get('format')} {after.get('arch')})")
    return 0


def cmd_restore(args):
    manifest = load_manifest()
    entries = manifest.get("entries", {})
    selected = []
    missing = set()
    quiet = args.quiet or args.json

    if args.binary:
        wanted = set()
        for p in args.binary:
            expanded = os.path.abspath(os.path.expanduser(p))
            if os.path.isdir(expanded):
                expanded = resolve_desktop_ls_in_dir(expanded) or os.path.join(expanded, "resources", "bin", "language_server.exe")
            wanted.add(os.path.normcase(os.path.realpath(expanded)))
        for key, meta in entries.items():
            norm_key = os.path.normcase(key)
            if norm_key in wanted:
                selected.append((meta.get("target_path") or key, meta))
        found_keys = {os.path.normcase(p) for p, _ in selected}
        missing = wanted - found_keys
    else:
        selected = [(meta.get("target_path") or key, meta) for key, meta in entries.items()]

    if not selected:
        if args.json:
            print(json.dumps({"ok": False, "error": "没有可还原的备份记录"}, ensure_ascii=False, indent=2))
        elif not quiet:
            print("没有可还原的备份记录。")
        return 1

    failed = len(missing)
    results = [{"path": p, "ok": False, "error": "没有备份记录"} for p in sorted(missing)]

    for real, meta in selected:
        if _AGY.is_official_antigravity_path(real):
            failed += 1
            results.append({"path": real, "ok": False, "error": "拒绝处理官方 Antigravity 路径"})
            continue
        backup = meta.get("backup")
        if not backup or not os.path.exists(backup) or not os.path.exists(real):
            failed += 1
            results.append({"path": real, "ok": False, "error": "目标或备份文件不存在"})
            continue

        with open(real, "rb") as fh:
            cur_sha = hashlib.sha256(fh.read()).hexdigest()
        if cur_sha != meta.get("patched_sha256") and not args.force:
            failed += 1
            results.append({"path": real, "ok": False, "error": "目标已被更新或改动，未还原（可加 --force）"})
            if not quiet:
                print(f"[skip]    {real} 已变化，跳过还原（加 --force 可强制覆盖）", file=sys.stderr)
            continue

        with open(backup, "rb") as fh:
            original = fh.read()
        if hashlib.sha256(original).hexdigest() != meta.get("original_sha256"):
            failed += 1
            results.append({"path": real, "ok": False, "error": "备份文件 SHA-256 校验失败"})
            continue

        try:
            atomic_write(real, original)
        except (OSError, PatchError) as exc:
            failed += 1
            results.append({"path": real, "ok": False, "error": str(exc)})
            if not quiet:
                print(f"[failed]  {real}  {exc}", file=sys.stderr)
            continue
        verify = analyze_pe_bytes(original)
        results.append({"path": real, "ok": True, "status": verify.get("status"), "backup": backup})
        if not quiet:
            print(f"[restored] {real} <- {backup}")

    if args.json:
        print(json.dumps(json_safe({"ok": failed == 0, "results": results}), ensure_ascii=False, indent=2))
    return 0 if failed == 0 else 1


def cmd_install_task(args):
    if os.name != "nt":
        raise PatchError("install-task 仅适用于 Windows 11 环境")
    interval = max(1, min(1439, int(args.interval_minutes)))
    script = os.path.realpath(os.path.abspath(__file__))
    py_exe = sys.executable
    pyw_cand = os.path.join(os.path.dirname(py_exe), "pythonw.exe")
    runner = pyw_cand if os.path.isfile(pyw_cand) else py_exe
    tr_cmd = f'"{runner}" "{script}" patch --quiet'
    res = subprocess.run(
        ["schtasks", "/Create", "/SC", "MINUTE", "/MO", str(interval), "/TN", TASK_NAME, "/TR", tr_cmd, "/F"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        print((res.stderr or res.stdout).strip(), file=sys.stderr)
        return 1
    print(f"已注册 Windows 计划任务 {TASK_NAME}（每 {interval} 分钟自动检查修复一次）")
    return 0


def cmd_uninstall_task(_args):
    if os.name != "nt":
        raise PatchError("uninstall-task 仅适用于 Windows 11 环境")
    res = subprocess.run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], capture_output=True, text=True)
    if res.returncode != 0:
        print((res.stderr or res.stdout).strip(), file=sys.stderr)
        return 1
    print(f"已移除 Windows 计划任务 {TASK_NAME}")
    return 0


def cmd_task_status(_args):
    if os.name != "nt":
        raise PatchError("task-status 仅适用于 Windows 11 环境")
    res = subprocess.run(["schtasks", "/Query", "/TN", TASK_NAME, "/FO", "LIST", "/V"], capture_output=True, text=True)
    if res.stdout:
        print(res.stdout.rstrip())
    elif res.stderr:
        print(res.stderr.rstrip(), file=sys.stderr)
    return 0 if res.returncode == 0 else 1


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--binary", action="append", default=[], metavar="PATH", help="只处理指定文件或应用目录（可重复）")
    common.add_argument("--glob", action="append", default=[], metavar="PATTERN", help="额外按 glob 匹配目标（可重复）")
    common.add_argument("--no-cli", action="store_true", help="不自动扫描 agy.exe CLI")
    common.add_argument("--no-vscode", action="store_true", help="不自动扫描 VSCode 扩展 (~/.gemini/bin/agy.exe)")
    common.add_argument("--no-desktop", action="store_true", help="不自动扫描桌面克隆版 Antigravity-Unlocked")
    common.add_argument("--json", action="store_true", help="输出 JSON")
    common.add_argument("--quiet", action="store_true", help="只输出错误")

    parser = argparse.ArgumentParser(
        prog="windows-unlock.py",
        description="Windows 11 端 Antigravity (桌面克隆版 / agy CLI / VSCode 扩展) 独立地区解锁工具",
    )
    parser.add_argument("--version", action="version", version=f"windows-unlock {TOOL_VERSION}")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("status", parents=[common], help="只读检查补丁状态（默认）")
    p_patch = sub.add_parser("patch", parents=[common], help="备份并解锁目标")
    p_patch.add_argument("--dry-run", action="store_true", help="只分析，不写入")

    p_desk = sub.add_parser("build-desktop", help="只读克隆官方 Windows 桌面端并生成独立解锁副本")
    p_desk.add_argument("--from", dest="src", default=None, help="指定官方源目录")
    p_desk.add_argument("--app", default=None, help="指定输出副本目录（默认 %%LOCALAPPDATA%%\\Programs\\Antigravity-Unlocked）")
    p_desk.add_argument("--no-overwrite", action="store_true", help="目标已存在时不覆盖")
    p_desk.add_argument("--json", action="store_true", help="输出 JSON")

    p_restore = sub.add_parser("restore", parents=[common], help="从备份清单还原")
    p_restore.add_argument("--force", action="store_true", help="目标 sha256 变化时仍强制还原")

    p_install = sub.add_parser("install-task", help="注册 Windows 计划任务（更新后自动重打）")
    p_install.add_argument("--interval-minutes", type=int, default=10, metavar="N", help="检查间隔分钟数（默认 10）")
    sub.add_parser("uninstall-task", help="移除 Windows 计划任务")
    sub.add_parser("task-status", help="查看 Windows 计划任务状态")

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command or "status"
    if cmd == "status":
        for key, val in (
            ("binary", []),
            ("glob", []),
            ("no_cli", False),
            ("no_vscode", False),
            ("no_desktop", False),
            ("json", False),
            ("quiet", False),
        ):
            if not hasattr(args, key):
                setattr(args, key, val)
        return cmd_status(args)
    if cmd == "patch":
        return cmd_patch(args)
    if cmd == "build-desktop":
        return cmd_build_desktop(args)
    if cmd == "restore":
        return cmd_restore(args)
    if cmd == "install-task":
        return cmd_install_task(args)
    if cmd == "uninstall-task":
        return cmd_uninstall_task(args)
    if cmd == "task-status":
        return cmd_task_status(args)
    parser.error(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except PatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
