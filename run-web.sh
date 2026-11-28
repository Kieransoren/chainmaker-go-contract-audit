#!/usr/bin/env bash
set -eu
package_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export AUDIT_PROJECT_ROOT="$package_dir/demo-project"
chmod +x "$package_dir/build/audit-linux"
runtime="$package_dir/runtime/llama.cpp/llama-server"
if [ -f "$runtime" ]; then
    chmod +x "$runtime"
else
    runtime=""
fi
exec "$package_dir/build/audit-linux" serve --listen 127.0.0.1:8787 --disclosure-local --disclosure-demo \
    --examples-dir "$package_dir/examples" --gguf-dir "$package_dir/models" --gguf-runtime "$runtime" "$@"
