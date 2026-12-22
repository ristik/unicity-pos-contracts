# Historical P85 hook gas

For regen13 use [the registry election measurements](registry-election.md). The records script still measures acknowledgement, staging, closure and recovery. The figures below describe the previous generation.

Measured by `script/measure-hook-gas.sh V L C [kind...]` (test `test/p85/HookGasCold.t.sol`). The committee is the worst the caps admit: `nMax` members of `lMax` lots each. The scenario is built in `setUp`, so the measured call (`custody.applyRootRecords(1)` or `election.elect`) is the first touch of every account and slot it reads, as the system call meets them in a fresh transaction (the older `HookGas.t.sol` figures are measured inside the transaction that built the state: warm, a lower bound). `RecoveryAck + saved closure` is the RecoveryAck of a J whose closure is already staged (pending-J path): it activates J, derives K (one exposure per incumbent member) and applies the saved closure. Gas, `forge 1.8.1`, solc 0.8.37, p85 profile (`optimizer_runs = 1`).

| caps (vMax/lMax/nMax) | Ack | stage J's closure | closure of an Active J | **RecoveryAck + saved closure** | election (plain) | election (heavy) |
|---|---|---|---|---|---|---|
| 16/2/8 | 336,714 | 649,697 | 1,231,101 | **3,759,403** | 5,477,917 | 5,664,478 |
| 32/4/10 | 359,184 | 1,256,739 | 2,276,277 | **6,128,272** | 9,792,999 | 10,746,768 |
| 64/8/16 | 426,594 | 3,476,313 | 6,033,901 | **14,519,792** | 24,146,106 | 27,995,996 |
| 128/8/16 | 426,594 | 3,476,313 | 6,033,901 | **14,519,792** | 36,588,502 | 47,254,213 |

The largest supported committee has 16 seats. The 128/8/16 row uses the maximum P85 index and lot counts.

## What it implies for the pinned hook reservation

The historical devnet profile reserves `H_records x hookRecordGas` for the records and `electGas` for the election inside `systemGas`. Its pins are `hRecords = 2`, `hookRecordGas = 3,000,000`, `electGas = 6,758,060` and `systemGas = 300,887,744`.

- The 3,000,000-gas record reservation is below the 3,759,403 gas required by a cold RecoveryAck with a pending closure at 16/2/8. Recorded lane committees had four or five members with one lot each.
- The table applies a 1.25 margin to the worst record and the heavy election, rounded up to whole gas. The record allowance covers `H_records = 2`.

| caps | records: H_records=2 x 1.25 x the worst record | election price (1.25 x heavy) | hook gross | share of the pinned systemGas 300,887,744 |
|---|---|---|---|---|
| 16/2/8 | 2 x 4,699,254 = 9,398,508 | 7,080,598 | 16,479,106 | 5.5% |
| 32/4/10 | 2 x 7,660,340 = 15,320,680 | 13,433,460 | 28,754,140 | 9.6% |
| 64/8/16 | 2 x 18,149,740 = 36,299,480 | 34,994,995 | 71,294,475 | 23.7% |
| 128/8/16 | 2 x 18,149,740 = 36,299,480 | 59,067,767 | 95,367,247 | 31.7% |

- The historical 300,887,744 system gas also covers the B1 import and finalize terms. A profile with larger caps must recompute the whole system envelope.
- Not measured: a closure of an Active J that is the incumbent of a pending session (the session locks only defer the release), and committees of different lot counts per member (the worst case here is uniform, `lMax` per member). The RecoveryAck dominates every record, as it should: it derives K and closes J in one record.

## What the figures do not include

- **The real registry's `recordAt` cost** (measured, `test/RegistryRecordAtGas.t.sol`, cold): the real `recordAt` is 47,361 for a RecoveryAck (nine payload words) and 39,623 for a Closure, against 40,391 and 33,756 for the stand-in these figures use, so the figures understate the real read by about 6-7k per record (0.2% of the RecoveryAck at 16/2/8); the four count/target/clock reads are 23,330 (the hook's gate reads are budgeted at 150,000). The 1.25 margin absorbs both; the records come from `MockRootRecords`, called by the test contract.
- **`SessionClosed` and `Retirement` records are unmeasured** here (the warm figures of `HookGas.t.sol` bound them far below the RecoveryAck: 0.4M and 0.2M at four members). Only the records that scale with the committee (Ack, the staging and the closure of J, the RecoveryAck) and the election are in the table.
- Cold recovery gas at `vMax = 16` was 2,475,851 for 5 members with 2 lots each, 2,436,978 for 6 with 1 lot each, 2,897,998 for 6 with 2 lots each, and 3,320,148 for 7 with 2 lots each.

## Sixteen-seat PoS certified miss

`PosPopMissSixteenTest` measures the real adapter's cold Expired, PoPMissed
(all 16 bits) and SessionClosed callback. Contracts main used 1,735,565 gas.
The publication guard uses 1,735,571 gas, a six-gas increase. The test
verifies the callback fits its three-record stipend and parks all 16 members.
