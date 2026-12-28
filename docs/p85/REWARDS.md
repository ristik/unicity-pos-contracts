# Operator rewards and prospective governance: published behavior

Development behavior of `RewardPool` and `GovernanceParams` (T8 #47 / P7 #54; design `briefs/t8-p7-design.md`). Production funding, rates, the governance
authority and its succession are not set here (they belong to the production reviews, bft-core #439). These contracts are not audited.

## Who is paid, and for what

- **Assignment, not performance.** Rewards are paid per authenticated *assignment interval* to the operator payees frozen in the assignment's exposures,
  weighted by the committed (quantized) weight. Nothing measures signing, participation or uptime: **an assigned but idle validator receives the same
  reward as a working one**, and a validator that is not assigned receives nothing, however well it behaves. There are no participation counters.
  The penalty on the bond is the separate evidence path (`Evidence`).
- **Members in good standing only.** Once a proof against a member is accepted, it earns nothing for any interval that ends after the certified time of
  the acceptance (`Evidence.excludedFrom` holds that time plus one). There are no partial intervals: the interval in which the proof is accepted
  is unpaid as a whole. The share goes back to `available`; the other members' shares do not change. An interval that ended at or before the
  acceptance is paid in full, whenever it is closed, and credits already given stay claimable.
- **Only BFT Core validator-entity operators.** The payee is the `operatorPayee` of the identity's accepted binding. There is no EVM-node incentive and no PoA
  operator remuneration on chain.
- **Certified time.** Rewards count certified seconds (the UC time of the root records), not root rounds, so the payment per day does not depend on how
  fast the rounds are. Seconds in which the chain stood still are paid like any other. Rewards start at the genesis UC time, so a delayed launch
  counts toward the first interval, as it does toward the first election.
- **Authenticated timeline.** The pool reads the root records the registry holds and custody has applied, never caller-supplied finality, weights or payees.
  A committee is paid until the UC time of the record that acknowledges its successor (Ack or RecoveryAck), and the successor from there. The progress
  offsets in the record play no part. SessionClosed, Closure and Retirement move no boundary. A candidate that was never acknowledged earns nothing. This
  includes a committee J that the root installed and then replaced by the restored incumbent K: it gets an empty interval, because no record
  holds the time of its offsets, and the incumbent slate is paid throughout.

## Accounting

- Intervals are half-open `[a, b)` of certified seconds. `b` is the earliest of the owner's end, the next multiple of 1,000 seconds
  and the time at which a new policy snapshot (a rate change) took effect. A caller chooses no endpoint or length. Every end is a number from the
  records and each interval starts where the last one ended, so no second is paid twice or left out, also when several rounds share a second.
- An interval is closed only up to the registry's current UC time, and the tail of the latest assignment only when the pool and custody have applied every
  record of the root's log as of the last import (`recordCount` equals `recordTargetCount`). A record ordered later cannot carry an earlier time, so an
  open election result or a pending handover does not hold settlement back.
- The rate is in base units per 1,000 certified seconds. Budget = `min(floor(rate * length / 1000), available)`; each member gets `floor(budget * weight / totalWeight)`; the rounding dust returns to `available` in
  the same call. Zero funding or a zero rate gives a zero budget and still advances; later funding never reopens a closed interval. One call closes one
  interval and settles it atomically (committees are at most 16 members; a larger genesis committee is refused at deployment).
- **Conservation:** `balance = available + unclaimed credits + surplus`. Value that arrives other than through `fund()` or the genesis allocation (a forced
  transfer) is surplus and is never allocated. Principal, custody credits, treasury credits, bridge backing and `FeeCollector.rewardPot` are never touched.
- **Exhaustion:** when `available` is spent, budgets shrink to what is left and then to zero. Principal is unaffected, as the pool holds none.
- **Gas.** The pool is ordinary EVM work, not part of the mandatory hook. At the largest committee (16 members of one lot) a cold `advanceRecords(2)` costs
  about 199,000 gas and a cold `closeInterval` about 761,000; `test/p85/RewardsGas.t.sol` asserts ceilings of 500,000 and 1,700,000 (more than twice as much) so a
  change that makes either several times dearer fails.
- Claims are pull payments, `claim(amount, to)` by the payee; a recipient that reverts fails only its own claim.

## Governance of the economic parameters

- The ten economic and protection policy fields and the reward rate change only through `GovernanceParams`: one pending proposal, a delay of 2,000
  progress rounds **and** 3,600 UC seconds, execution only schedules, and the election entry point activates it at its next eligible boundary. Bounds
  (`PolicyBounds`, rate at most 10 UCT per 1,000 certified seconds) are checked at queue, execute and activation.
- A snapshot never changes and its ID is never reused. Existing assignments, lots and cases keep the terms they captured; a reduction affects only new
  obligations.
- **Immutable in this deployment:** bond unit and minimum, election cadence and cardinality, turnover, module addresses, resource and gas limits, checkpoint
  and clock policy. There is no setter; a change is a new genesis.
- **Fee rewards are not distributed.** Collected fees stay in the `FeeCollector` (treasury credit and its `rewardPot`); assignment-attributed fee
  distribution is a separate, later scope decision.
