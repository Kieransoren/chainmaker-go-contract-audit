#!/usr/bin/env bash
set -eu
package_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$package_dir/source/delivery"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$package_dir/build/audit-linux-rebuilt" ./cmd/audit
