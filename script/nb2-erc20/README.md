# ERC20 NB2 contract checks

The version 3 profile uses the factory, vault and recovery templates in
`src/nb2/erc20`. The generator specializes the pinned native source for the
ERC20 receipt, config, asset checks and token custody. The native sources
compile from their original paths with their existing settings.

Run the checks with Foundry 1.8.1 and Solidity 0.8.37.

```sh
python3 script/nb2-erc20/generate.py --check
forge fmt --check
FOUNDRY_OUT=out-fixture FOUNDRY_CACHE_PATH=cache-fixture forge test --match-path 'test/nb2/erc20/*.sol'
forge build --force --sizes src/nb2/erc20
bash script/nb2/build-artifacts.sh
python3 script/nb2-erc20/measure-activation.py
python3 script/nb2-erc20/compare-native.py /path/to/baseline .
```

The activation measurement creates a disposable loopback Cancun node. It mines
two callers' activation transactions for the same token in one block. The
receipt identifies which transaction created the pair. The script also
measures a later idempotent lookup with empty initcodes.
Use `--sdk-root <fixture-root-trust-pin>` to export the production ERC20
profile's deployed graph and the receipt for two activations in one transaction.
The measurement reads the shared `FlatReceipts` artifact from `out-nb2`. The
native hash comparison uses the same isolated build on both checkouts.

The binary proof fixtures come from the ERC20 vectors at bft-core
`273bbc18e1dd66da6719b63a964ab24b8b3c1ee6`, made for packet version
0x0102: in a disposable copy set `flatFresh = true` and build the verifier of
the other generation with `fixtureVerifier`. Run the Go oracle with
`NB2_ERC20_VECTORS` pointing to the JSON output path and
`go test ./reference/nativebridge -run '^TestERC20FlatReturnVectors$' -count=1`.
Decode the first asset's Gamma, Evidence, Verdict, Packet, Complete and
Recovery fields as hex into their lowercase `.bin` files. The second asset's
Gamma supplies `foreign-gamma.bin`. Solidity runs the receipt and lineage
logic over those bytes with B1 and RSMT responses supplied by the test harness.
The Go oracle checks the signed witnesses against fixture authorities.

The files in `test/nb2/erc20/immediate` are one deposit, its mint and its
return, for the gas measurement. They come from the same commit's test
helpers: the `immediate.certificate` case of `fresh_lineage_test.go`, built
on `newFreshFixture(t, "erc20", true)`.

Deploy or reuse the pinned FlatReceipts implementation and deploy the ERC20
lineage, ordinary verifier and factory under the selected release pins.
Set the factory release's final `uint64 sealSpacing` field to the minimum
number of execution blocks between successful seals. The factory fixes it
for every vault it activates and exposes it as `SEAL_SPACING()`. Zero
disables the rule and is the setting used by the activation measurement.
Derive Γ from `factory.config(token)` after checking the selected chain and
factory. Submit `activate` with the two complete, argument-free templates.
Record the certified `ERC20Activated` locator and both runtime hashes for the
wallet. Funding requires separately qualified ERC20 settlement measurements.
The SDK simulates the vault's `previewPayout(address,uint256)` with a bounded
`eth_call`. Its `PayoutPreviewPassed()` revert confirms the exact deltas and
rolls back the token transfer.
