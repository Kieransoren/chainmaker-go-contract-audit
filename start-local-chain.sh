#!/usr/bin/env bash
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if ! command -v python3 >/dev/null; then
    echo '请在 Linux 或 WSL2 Ubuntu 中安装 Python 3.9 或更高版本，再启动本地链。' >&2
    exit 4
fi
exec python3 -B "$root/chain/local/deploy.py" "$@"
