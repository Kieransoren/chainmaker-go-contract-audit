#!/usr/bin/env bash
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
dest=${1:?请指定构建工具的输出目录}
mkdir -p -- "$dest"
dest=$(CDPATH= cd -- "$dest" && pwd)
go_bin=${AUDIT_GO_BIN:-go}
if ! command -v "$go_bin" >/dev/null && [[ -x /usr/local/go/bin/go ]]; then
    go_bin=/usr/local/go/bin/go
fi
if ! command -v "$go_bin" >/dev/null || ! command -v gcc >/dev/null || ! command -v 7z >/dev/null; then
    echo '从 GitHub 源码首次部署需要 Linux amd64 Go 1.18.10、C 编译器和 7z。请按 README 安装。' >&2
    exit 4
fi
export GOOS=linux GOARCH=amd64 GO111MODULE=on
dir=$(mktemp -d "$dest/.build.XXXXXX")
trap 'rm -rf -- "$dir"' EXIT

go_build() {
    local module=$1 target=$2 cgo=$3
    shift 3
    (cd "$module" && CGO_ENABLED="$cgo" "$go_bin" build -mod=readonly -trimpath -buildvcs=false -o "$dir/$target" "$@")
    mv -- "$dir/$target" "$dest/$target"
}

if [[ ! -x "$dest/audit-linux" ]]; then
    go_build "$root/source/delivery" audit-linux 0 ./cmd/audit
fi
if [[ ! -x "$dest/chain-sdk-linux" ]]; then
    go_build "$root/bridge-source/chain-sdk" chain-sdk-linux 1 .
fi
if [[ ! -x "$dest/disclosure-acceptance-linux" ]]; then
    go_build "$root/bridge-source/chain-sdk" disclosure-acceptance-linux 1 ./cmd/disclosure-acceptance
fi
if [[ ! -x "$dest/chainmaker-cryptogen-linux" ]]; then
    tar -xzf "$root/chain/local/vendor/cryptogen-2.3.4-source.tar.gz" -C "$dir"
    go_build "$dir/chainmaker-cryptogen/src" chainmaker-cryptogen-linux 1 .
fi
if [[ ! -f "$dest/audit-disclosure-registry.7z" ]]; then
    # Docker-Go expects one executable at the top level of the archive.
    (cd "$root/source/contracts/audit_disclosure" &&
        CGO_ENABLED=0 "$go_bin" build -mod=readonly -trimpath -buildvcs=false -ldflags='-s -w' -o "$dir/audit_registry" .)
    (cd "$dir" && 7z a -t7z -mtc=off -mta=off -mtm=off audit-disclosure-registry.7z audit_registry >/dev/null)
    mv -- "$dir/audit-disclosure-registry.7z" "$dest/audit-disclosure-registry.7z"
fi
