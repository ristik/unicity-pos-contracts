#!/usr/bin/env bash
# Build the native NB2 v1.1 release artifacts and print their Keccak manifest.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
check=false
if [[ ${1:-} == --check ]]; then
    check=true
    shift
fi
if [[ $# -gt 1 || ${1:-} == -* ]]; then
    echo "Usage: $0 [--check] [contracts-checkout]" >&2
    exit 2
fi
cd "${1:-$repo}"

version=$(forge --version)
if [[ ${version%%$'\n'*} != "forge Version: 1.8.1" ]]; then
    echo "NB2 release artifacts require Forge 1.8.1" >&2
    exit 1
fi

# Ignore settings from a caller's full-project build. An offline compiler path
# may be supplied in NB2_SOLC, but must produce the pinned compiler version.
unset "${!FOUNDRY_@}" "${!DAPP_@}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
targets=(
    src/nb2/verifier/flat/FlatReceipts.sol
    src/nb2/verifier/flat/FlatLineage.sol
    src/nb2/verifier/flat/NativeBridgeVerifier11.sol
    src/nb2/verifier/flat/NativeBridgeRecovery11.sol
    src/nb2/NativeBridgeVault11.sol
)
FOUNDRY_CONFIG="$here/foundry.toml" forge build --use "${NB2_SOLC:-0.8.37}" \
    --out "$tmp" --no-lint "${targets[@]}" >&2

artifacts=(
    FlatReceipts.sol/FlatReceipts.json
    FlatLineage.sol/FlatLineage.json
    NativeBridgeVerifier11.sol/NativeBridgeVerifier11.json
    NativeBridgeRecovery11.sol/NativeBridgeRecovery11.json
    NativeBridgeVault11.sol/NativeBridgeVault11.json
    NativeBridgeVault11.sol/NativeBridgeVault11Ordinary.json
)
for artifact in "${artifacts[@]}"; do
    name=${artifact##*/}
    name=${name%.json}
    if ! jq -e '.metadata.compiler.version == "0.8.37+commit.f401782d" and
        (.metadata.settings | .evmVersion == "cancun" and .viaIR == true and
        .optimizer == {enabled: true, runs: 1} and
        .metadata == {bytecodeHash: "none", appendCBOR: false})' "$tmp/$artifact" >/dev/null; then
        echo "$name was built with unexpected compiler settings" >&2
        exit 1
    fi
    creation=$(jq -er '.bytecode.object | select(test("^0x([0-9a-f]{2})+$"))' "$tmp/$artifact")
    runtime=$(jq -er '.deployedBytecode.object | select(test("^0x([0-9a-f]{2})+$"))' "$tmp/$artifact")
    creation_hash=$(cast keccak "$creation")
    runtime_hash=$(cast keccak "$runtime")
    jq -cn --arg name "$name" --arg creation "$creation_hash" --arg runtime "$runtime_hash" \
        '{($name): [$creation, $runtime]}' >>"$tmp/hashes.jsonl"
done
jq -s add "$tmp/hashes.jsonl" >"$tmp/hashes.json"

if $check; then
    diff -u "$repo/artifacts/nb2-v1.1-keccaks.json" "$tmp/hashes.json"
else
    for artifact in "${artifacts[@]}"; do
        mkdir -p "out-nb2/${artifact%/*}"
        cp "$tmp/$artifact" "out-nb2/$artifact"
    done
    cat "$tmp/hashes.json"
fi
