#!/usr/bin/env bash
set -u
package_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export AUDIT_PROJECT_ROOT="$package_dir/demo-project"
chmod +x "$package_dir/build/audit-linux"
exec "$package_dir/build/audit-linux" scan --path "$AUDIT_PROJECT_ROOT" --mode rule --ai off --project r91-prototype "$@"
