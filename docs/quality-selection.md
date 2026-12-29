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

## When service is unclear

Without a healthy majority the election normally pauses (Hold). A small group of
collectors can cause this by dropping the blocks it should collect, because the
missed root turns count against the previous leaders. The root looks for such a
group in its history. If it finds one, `counted` names the members whose service
is good apart from those missed root turns. Bit i is row i.

The election then goes on in Routine, or in EmergencyRepair if silent members
leave no reserve. The service classes stay as they are, so a named member that
isn't healthy can't raise its voting weight or be displaced by a higher bid.

The contract can't see the group. It refuses the evidence if healthy members
have a majority anyway, if the named members have none, or if one of them isn't
in the committee, has poor root duty or fails the vote or EVM test. The root
uses fixed thresholds for this, so the policy must have the same ones.

## Voting increments and page limits

The fine policy applies when the voting limit is above four vote units. The
minimum bond and the limit must then be multiples of the unit, the minimum at
least ten units, and the limit times the largest roster at most 65,536 units.
The genesis plan sets all three values, for example a unit of 10 UCT, a minimum
bond of 100 UCT and a voting limit of 200 UCT. Rank applicants by their full
principal and try up to three entry awards: the limit, the minimum and one
between them (200, 150 and 100 UCT in the example), starting at
the largest backed level. Keep the cap flag if the award leaves whole units
unused. The remaining stake can qualify for an increase in a later election.
Changing keys also uses the entry awards. For example, a validator with
160 UCT and 16 votes can receive 15 votes on rebinding. It may regain the
remaining vote at a later election as a healthy survivor.

Routine first completes the roster changes and any proven reductions. It then
tries the largest outstanding increment for all eligible healthy survivors,
limiting each to its backed weight. Decrease the common increment in at most
ten equal steps until it passes. Then try one further unit per raiser in increasing ID
order, even if no common step passed. Hold and emergency repair skip raises.
Each trial and the final check use the existing continuity and service limits.

An interrupted action starts over on a fresh page of 32 trials. This is why
the earlier finite policies stop at four units. With the fine policy a
departure takes at most 26 trials. Each of three entry levels can occur with
or without a cap, with at most three, two or one awards respectively. Include
removal alone and allow a second attempt with proven reductions in every case.
The common step has its own action at bit 95 and takes at most ten trials.
Growth uses bits starting at 80 and cannot reach 95 under the turnover limit.
Each individual increase uses its existing seat action.

The PoS adapter and registry allow 16 million gas for the callback. The
registry regression tests in `test/vr/quality/FineElectionBudget.t.sol`
advertise only 10 million at genesis. They require a healthy reservation
under that lower limit and bound the whole cold evidence call separately.
The selector test in `SelectionBudget.t.sol` also bounds the uneven
16-seat case with a full waiting list.

## Members outside the values in force

The registry's policy holds the minimum bond and the voting limit in force. If
they differ from the values under which a committee was elected, that committee
and an exact return to it stay valid. Only the stake behind each weight is
checked again. For a new roster:

- A new member, or one with new keys, needs the minimum bond and gets no weight
  above the limit.
- A sitting member may stay below the minimum bond or above the limit if neither
  its raw weight nor its votes rise.
- Members below the minimum bond leave after scheduled removals and silent
  members, smallest stake first. If the change limits don't permit it, they
  stay, and the rest of the election goes on. The registry's own repair keeps
  them unless their stake has fallen since they were elected.
- Weights above the limit are lowered together after the departures (action
  bit 94). If the change limits don't permit it, all of them stay and the next
  election tries again. Such a weight may still be clipped by the quarter cap.

Governance changes the two values with `SetStakeValues(minimumBond, votingLimit)`,
change kind 12. Both are whole votes, the minimum is at least ten votes, the
limit is at least the minimum and at most 4,096 votes, so that the votes of
sixteen members are never divided. A genesis follows the same relations.
At most a quarter of the members may be below a new minimum, and as many as the
smallest permitted committee must hold it. The registry checks this before it schedules the change;
the roots check it for the committees of the result that carries the change. The
Boundary of that result puts the values in force, and the next election uses
them. Only one such change can be pending.

`test/p85/fixtures/stake-values.json` has accepted and refused rosters for these
rules, for this repository and for the root.

## Reproduction

Run from the contracts checkout with pinned submodules. The BFT checkout
must use the reference model from commit `064ddb95e9bca22b4e7108145024329828fa2ea4`.

```sh
python3 script/quality-crosscheck.py ../bft-core --check
forge test --match-path 'test/p85/quality/*' -vv
forge build --sizes src/p85/quality
```

`test/p85/fixtures/quality-vectors.json` holds the records and expected decisions
that the root node and the execution client also test. Create it from a BFT
checkout that has the same vectors (the script checks their hash):

```sh
python3 script/quality-vectors.py ../bft-core
```

The Python driver checks the model source hash before running it. It packs
seeded model outputs into a test-only binary stream. The stream is independent
of the protocol wire format. The gas tests include a cold call, input encoding
and result decoding. They exclude the host read, storage, lock and handoff.
