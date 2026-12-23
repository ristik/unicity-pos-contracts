# Pure service election

`QualitySelectionEngine.select` evaluates one authenticated service gate. It is
stateless and has no access to the live registry. The existing ElectionPolicy
continues to call its original selector until the integration change removes
that call and the old implementation together.

## Calling convention

The host supplies the opened origin, gate, policy, last acknowledged roster O,
frozen queue and typed current evidence. It authenticates the technical record,
assignment preimages and binding ownership before entry. The engine checks
canonical ABI, gate agreement, the installed conversion, policy values, row
constraints, ordering and the binding references of incumbents. Caller-supplied
values alone do not prove a certified origin.

`EvidenceCodec` checks the native record pair against two independent contexts
and the committed statistical hash. Its initialization entry also requires
identical zero records. The host supplies the origin, TR hash and authorized
round from the opened input. It forwards only the current typed record.
A summary with zero QCs can still carry scored turns.

Rows, masks and departures use increasing ID order in O. A pick indexes the
**frozen offers**, which include the incumbents. Read the selected principal,
generation, binding and consent from that queue. Only the clipped backing units
and effective votes are recomputed. The host must reserve all lots, confirm the
locked exposures and recheck the complete proposal before publication.

- An empty primary keeps O in force. Departures are all zero.
- A nonempty primary is a proposed reservation. Only a successful atomic lock
  can publish it as reserved. A failed lock must clear the departures and
  record the failed attempt.
- The second return value counts trial checks, including the final recheck
  for a changed primary. It has no authorization effect.

`Limits.check` is the independent PoS roster check. Its caller supplies
certified classes and actual departure reasons, including any binding
authorization. Native PoS uses Routine, zero masks, no arrivals and only
mandatory or governance departures. An exact return must reproduce all of O.
O and its return use the fixed 4–16 seat bounds. A proposed primary must
also be in the active governance range or strictly closer to that range than O.
The overlaps exchange places, the distance and Routine bounds are symmetric,
and a shrinking return has ratio one against each acknowledged weight.
The forward repair authorization and reserve test apply once.

Use `Service.completedAt` with the certified block number and shared sequence counter.
`Service.acknowledge` fixes the two deadlines at ordinary acknowledgement
and cancels a poor-service bid. Keep the counter and deadlines by stable
identity. A fresh eligible application is required after both deadlines.
Consume a readiness deferral on the next completed evaluation, including Hold.

## Reproduction

Run from the contracts checkout with pinned submodules. The BFT checkout
must contain commit `fa1c9977cebd02b7808c8e6211d339aa11da2205`.

```sh
python3 script/quality-crosscheck.py ../bft-core --check
forge test --match-path 'test/p85/quality/*' -vv
forge build --sizes src/p85/quality
```

The Python driver checks the model source hash before running it. It packs
seeded model outputs into a test-only binary stream. The stream is independent
of the protocol wire format. The gas tests include a cold call, input encoding
and result decoding. They exclude the host read, storage, lock and handoff.
