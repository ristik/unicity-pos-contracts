#!/usr/bin/env bash
# Write artifacts/erc20-issuer-v1.json: the published bytecode of the issuer templates in src/issuer.
# --check compares it with a fresh build.
set -euo pipefail
cd "$(dirname "$0")/../.."

version=$(forge --version)
if [[ ${version%%$'\n'*} != "forge Version: 1.8.1" ]]; then
    echo "The issuer artifacts require Forge 1.8.1" >&2
    exit 1
fi

unset "${!FOUNDRY_@}" "${!DAPP_@}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
FOUNDRY_CONFIG=script/erc20-issuer/foundry.toml forge build --root . --no-lint --out "$tmp" src/issuer/*.sol >&2

for name in FixedSupplyToken CappedMintToken; do
    json="$tmp/$name.sol/$name.json"
    creation=$(jq -er .bytecode.object "$json")
    runtime=$(jq -er .deployedBytecode.object "$json")
    # The runtime hash is the same for every issuer only without immutables and linked libraries.
    jq -e '(.deployedBytecode | (.immutableReferences // {}) == {} and .linkReferences == {})' "$json" >/dev/null
    jq --arg name "$name" --arg creation "$creation" --arg creationHash "$(cast keccak "$creation")" \
        --arg runtimeHash "$(cast keccak "$runtime")" '{($name): {
            constructor: [.abi[] | select(.type == "constructor").inputs[] | {name, type}],
            functions: (.methodIdentifiers | keys),
            runtimeBytes: (.deployedBytecode.object | length / 2 - 1),
            runtimeHash: $runtimeHash,
            initcodeBytes: ($creation | length / 2 - 1),
            initcodeHash: $creationHash,
            initcode: $creation}}' "$json" >>"$tmp/templates"
done
jq -s --arg oz "$(git -C lib/openzeppelin-contracts rev-parse HEAD)" \
    --slurpfile meta "$tmp/FixedSupplyToken.sol/FixedSupplyToken.json" '{
        version: 1,
        compiler: ($meta[0].metadata | {solc: .compiler.version} + (.settings | {evmVersion, viaIR, optimizer, metadata})),
        openzeppelin: $oz,
        creation: "initcode || abi.encode(constructor arguments), no value, no trailing bytes",
        templates: add}' "$tmp/templates" >"$tmp/artifact.json"

if [[ ${1:-} == --check ]]; then
    diff -u artifacts/erc20-issuer-v1.json "$tmp/artifact.json"
else
    cp "$tmp/artifact.json" artifacts/erc20-issuer-v1.json
fi
