# Certified registry elections

This generation needs a fresh allocation. The module, its custody, and the registry are one deployment. Use the addresses and code hashes emitted by the genesis scripts, including the read facet and the four quality facets. Take runtime pins only from the genesis script because a normal build can produce different bytecode for `Evidence`. Custody delegates identity operations to the immutable implementation created at deployment. The two principal mappings follow the old custody slots.

## Execution

After opening the seal and importing the ordered records, call `qualityGate(origin)` once from the system account. The prepared gate persists across calls in the same block. It runs the watchdog before deciding whether work is possible. Only Service requests evidence. Pass the host's authenticated evidence to `electWithQuality` in that case. Use `elect` for the other paths. The pinned registry calls `recordQualityEntry` in the same frame as consumption. SealRegistry records a receipt bound to the imported round, origin and block at `F("quality.receipt")`. Finalization verifies it locally without an external call. A rejected or reverted entry leaves no receipt.

Gate, snapshot and evidence errors invalidate the operation. A failed funded adapter call marks the module Faulted and rolls back its assessment and locks. An ordinary refusal by custody produces a completed NoCandidate assessment. Neither path retries in that block. Fund the full contained call even when the expected result is Hold.

The registry uses one checked uint64 sequence for completed offers and exit requests. The stored block number and sequence give order within a block, including several actions in the same transaction. The gate uses certified progress and UC time for eligibility.

## Read and verify

Read `IQuality` at the registry address. Pin one certified state for all queries. `qualityStatus`, `qualityPolicy`, `qualityAssignment`, `qualityQueue` and `qualityOffer` describe the live state. `lastAssessment` includes the historical seats, queue and evidence needed to interpret the masks. Compare its predecessor with the assignment ID before displaying it as current. A missing assessment is unavailable. The VR output predecessor is a result ID.

`qualityOutput(resultId)` becomes available at publication and stays available after close, acknowledgement and recovery. Recompute the policy and quality hashes with typed ABI encoding and the domain labels in Quality and QualityHistoryFacet. Recompute the ordered change hash from the bound changes. Check the wrapped changes, snapshot, policy, members, exact return and output commitment at the original output slots. A view response alone does not establish a proof.

## Collateral and authority

Ranking uses the full remaining principal. The reservation includes all open lots and freezes the principal separately from the capped backing units and effective votes. A recovery keeps the original principal snapshot and exposures. The scheduled removals of the returned result go back to the queue with their original dates, so the next election performs them. Its other accepted changes stay active. The incumbent's request to leave remains pending until a feasible departure. Poor service changes waiting eligibility only on ordinary acknowledgement. It never debits custody or changes the owner of earned credits.

An incumbent key change needs matching delegation and registry staging. A new authority costs a departure and arrival. A payee change alone preserves authority. Native custody repair only considers incumbent removals and scheduled work. It uses the pinned custody and evidence contracts without entering the failed adapter.

## Reproducing the cold measurements

Run the following from the contracts checkout. The tests cool the generation between phases and prepare possession signatures outside the measured interval. The adapter call is nested inside the evidence entry, so do not sum those two figures.

```sh
for n in 4 5 6 7 8 9 10 11 12 13 14 15 16
do
  bash script/measure-elect.sh 20 1 "$n"
done
```

The script emits one JSON object per trial and includes the mixed trial at 16 seats. The mixed case combines many rejected replacements with a successful late shrink, a full offer index and 32 scheduled changes. It exercises both trial search and the cost of freezing a successful result. Check the call trace for the adapter allowance separately from storage, publication and acknowledgement. These measurements cover EVM execution. The paired client needs a separate measurement with its authenticated host input and full hook gas envelope.
