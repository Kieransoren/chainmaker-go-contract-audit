#!/usr/bin/env bash
set -eu
package_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export AUDIT_PROJECT_ROOT="$package_dir/demo-project"
chmod +x "$package_dir/build/audit-linux"
exec "$package_dir/build/audit-linux" serve --listen 127.0.0.1:8787 --disclosure-demo "$@"
