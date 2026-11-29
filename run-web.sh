#!/usr/bin/env bash
set -eu
package_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export AUDIT_PROJECT_ROOT="$package_dir/demo-project"
if [[ ! -f "$package_dir/build/audit-linux" ]]; then
    printf '%s\n' '找不到 build/audit-linux。请完整解压工程包，或按 README 构建工作台。' >&2
    exit 4
fi
chmod +x "$package_dir/build/audit-linux"

chain=false
for option in "$@"; do
    case "$option" in
        --) break ;;
        --disclosure-chain|--disclosure-chain=true) chain=true ;;
        --disclosure-chain=false) chain=false ;;
    esac
done

timeline=(--disclosure-local --disclosure-demo)
if [[ "$chain" == true ]]; then
    bridge="$package_dir/build/chain-sdk-linux"
    if [[ ! -f "$bridge" ]]; then
        printf '%s\n' '找不到 build/chain-sdk-linux，请完整解压工程包或编译 SDK 桥接程序。' >&2
        exit 4
    fi
    chmod +x "$bridge"
    timeline+=(--chain-bridge "$bridge" --chain-contract audit_byns_disclose_r01)
fi

runtime="$package_dir/runtime/llama.cpp/llama-server"
if [[ -f "$runtime" ]]; then
    chmod +x "$runtime"
else
    runtime=""
fi
exec "$package_dir/build/audit-linux" serve --listen 127.0.0.1:8787 "${timeline[@]}" \
    --examples-dir "$package_dir/examples" --gguf-dir "$package_dir/models" --gguf-runtime "$runtime" "$@"
