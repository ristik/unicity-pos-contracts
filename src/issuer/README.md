# Issue your own token on the Unicity EVM

Copy one contract, deploy it, and anyone can activate its bridge. Your token gets its own vault,
which locks ERC20 units while they circulate as Unicity tokens and pays them out when they return.

| Contract | Supply |
| --- | --- |
| [`FixedSupplyToken`](FixedSupplyToken.sol) | Minted once, at deployment. Nobody can change anything afterwards. Use this one if you can. |
| [`CappedMintToken`](CappedMintToken.sol) | One named address, the minter, can create new units up to a published cap. |

Both are the OpenZeppelin ERC20 with 18 decimals. They have no owner, setters, transfer tax, hooks,
proxy, burn, pause or blocklist.

## What you choose

Everything you choose is a constructor argument. The contract's code stays as it is.

| Argument | Rule |
| --- | --- |
| Name | 1 to 64 bytes |
| Symbol | 1 to 16 bytes. Wallets show it only if it is printable ASCII without spaces. |
| Holder | Receives the supply (the initial supply for `CappedMintToken`) |
| Supply, cap | Base units: 1,000,000 tokens are `1000000000000000000000000` |
| Minter | `CappedMintToken` only. It can't be replaced, so use a multisig. If its key is lost, issuance ends. If it is stolen, the thief can mint up to the cap. |

Symbols aren't unique. Publish your token's address, because that is what identifies it.

One vault holds at most the liability cap fixed in the network's bridge factory. The deployment
default is 10^27 base units, or 1 billion tokens. Your supply may be larger, but no more than the
cap can be bridged at the same time.

## Deploy

Deploy the published bytecode from
[`artifacts/erc20-issuer-v1.json`](../../artifacts/erc20-issuer-v1.json). With Foundry and `jq`:

```sh
initcode=$(jq -r .templates.FixedSupplyToken.initcode artifacts/erc20-issuer-v1.json)
args=$(cast abi-encode 'x(string,string,address,uint256)' 'Acme Token' ACME "$HOLDER" "$(cast to-wei 1000000)")
cast send --rpc-url "$RPC_URL" --account "$ACCOUNT" --create "$initcode${args#0x}"
```

Compiling a copy gives the same bytes if you keep the compiler settings in
[`script/erc20-issuer/foundry.toml`](../../script/erc20-issuer/foundry.toml) and the pinned
OpenZeppelin version. You may rename the contract and edit comments. Compare the hashes before you
deploy.

Then call `activate` on the network's `ERC20BridgeFactory`, as described in the
[bridge README](../../script/nb2-erc20/README.md). Publish the network, the token address, and the
creation and activation transactions.

## What must not change

A wallet can recognize a template without asking anybody if both of these hold:

- The creation transaction's data is the published `initcode` followed by the standard ABI encoding
  of the constructor arguments, and nothing else.
- The deployed code has the published `runtimeHash`. It is the same for every issuer, because the
  arguments are in storage.

The runtime hash alone isn't enough: other initcode could install the same code with different
balances. Any change to the logic, the compiler settings or the decimals gives a different token
that these checks don't cover. Wallet support for the checks is tracked in
[bft-core#1457](https://github.com/ristik/bft-core/issues/1457).

## If you add a pause or a blocklist

You can deploy and activate such a token, but it is no longer one of these templates, and wallets
can't promise that its holders can return it. The vault pays a return with an ordinary `transfer`:

- **Pause:** every payout reverts until you unpause. Holders may already have burned their Unicity
  tokens for the return. They keep the claim but get nothing while the pause lasts.
- **Blocked recipient:** that payout reverts. The recipient was fixed when the token was burned and
  can't be changed, so the value is stuck until you unblock the address.
- **Blocked vault:** nobody can return the token, including holders you have nothing against.
- **Unicity side:** your restrictions don't apply there. Tokens keep moving between holders, and the
  next holder learns of the block only on return.

A transfer tax breaks payouts in the same way, because the vault requires the exact amount to arrive.

## Measured limits

Measured with the longest name and symbol and the largest amounts, over cold and warm balances. The
larger of the two templates' figures is shown.

| | Measured | Limit |
| --- | --- | --- |
| Balance read by the vault | 5,480 gas | 30,000 |
| `transfer` or `transferFrom` by the vault | 37,956 gas | 150,000 |
| Deposit receipt | 784 bytes | 4,083 |
| Payout receipt | 590 bytes | 4,083 |
| Receipt of a payout that closes a segment | 2,861 bytes | 4,083 |

A transfer emits one `Transfer` event, and `transferFrom` emits no `Approval`. The receipt sizes are
for a direct call to the vault. A contract that wraps the call can add its own events to the receipt.

If a custom token's events push the receipt over 4,083 bytes, the payout that closes the segment
is refused. If every transfer produces too many events, the vault can't make any more payouts and
the deposited value stays locked. We recommend our templates because their events stay well below
the limit.

For a custom token, budget **1,379 bytes** for all events from one `transfer`, including events
from contracts it calls. This keeps every 64th payout within 4,083 bytes even with the widest
cumulative gas field used in the table. With four bytes of cumulative gas, a type 2 receipt
allows 1,383 bytes for those events. To count the RLP-encoded bytes, set `TX` to the hash of a
standalone transfer and `RPC` to your node's URL, then run this with Foundry and `jq`.

```sh
cast receipt "$TX" --rpc-url "$RPC" --json |
  jq -r '.logs[] | [.address, .topics, .data] | tojson' |
  while read -r log; do cast to-rlp "$log"; done |
  awk '{bytes += (length($0) - 2) / 2} END {print bytes}'
```

The figures are in [`snapshots/ERC20IssuerTokens.json`](../../snapshots/ERC20IssuerTokens.json). The
tests are `test/issuer` and `test/nb2/erc20/ERC20IssuerTokens.t.sol`.
