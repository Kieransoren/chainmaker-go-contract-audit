#!/usr/bin/env bash
set -eu
package_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
go_bin=${AUDIT_GO_BIN:-go}
if ! command -v "$go_bin" >/dev/null && [[ -x /usr/local/go/bin/go ]]; then
    go_bin=/usr/local/go/bin/go
fi
if ! command -v "$go_bin" >/dev/null; then
    echo '请先安装 Linux amd64 Go 1.18.10，安装步骤见 README。' >&2
    exit 4
fi
mkdir -p "$package_dir/build"
cd "$package_dir/source/delivery"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 "$go_bin" build -mod=readonly -buildvcs=false -trimpath -o "$package_dir/build/audit-linux-rebuilt" ./cmd/audit
