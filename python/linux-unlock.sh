#!/bin/bash
# Linux 独立地区解锁便捷入口：等价于 python3 python/linux-unlock.py "$@"
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v python3 >/dev/null 2>&1; then
  PY=python3
elif command -v python >/dev/null 2>&1; then
  PY=python
else
  echo "缺少 python3，无法运行 linux-unlock.py" >&2
  exit 1
fi

exec "$PY" "$DIR/linux-unlock.py" "$@"
