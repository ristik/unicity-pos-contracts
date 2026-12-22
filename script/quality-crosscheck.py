"""Pack local differential tests from the pinned BFT Python model.

Usage: python3 script/quality-crosscheck.py /path/to/bft-core [--check]
This is a test-only stream, separate from the shared protocol wire corpus.
"""
import argparse
import hashlib
import random
import struct
import subprocess
import types
from collections import Counter
from pathlib import Path

REV = 'e22b0475885bca2016570f00db27c68e3b57bff0'
SOURCE = 'core/continuity/testdata/validator_quality_reference.py'
HASH = 'a3bc9a62dfab6df460c3192dab6ebff220c79b02d8e27fe1b4b8f9a5ae430fa0'
OUT = Path(__file__).resolve().parents[1] / 'test/p85/fixtures/quality-crosscheck.bin'
REASONS = {'excluded': 1, 'governance': 3, 'service': 4, 'exit': 5, 'displacement': 6}


def run(ref):
    rng = random.Random(1307)
    stream = bytearray()
    counts = Counter()

    def put(fmt, *values):
        stream.extend(struct.pack('>' + fmt, *values))

    def case(n, main, scenario):
        l = 64 if main else 8
        p = ref.Parameters(window=l, collector_min=l//2, turn_min=l//2, bond_unit=100)
        # Fractional remainders affect ranking but do not buy a vote.
        scale = (1, 10_000, 1_000_000_000)[scenario % 3]
        count = rng.randint(n, 20)
        stakes = [rng.randint(1, 12)*100*scale + rng.randrange(100) for _ in range(count)]
        old = ref.reweight(tuple(ref.Seat(i+1, stakes[i]) for i in range(n)), p)
        ids = [s.identity for s in old]
        order = rng.sample(ids, n)
        silent = set()
        budget = ref.fault(old)
        if scenario % 4 == 0:
            for i in order:
                if old[i-1].weight <= budget:
                    silent.add(i)
                    budget -= old[i-1].weight
        voters = frozenset(ids) - silent
        collectors = sorted(voters)
        samples = []
        m = n*l - int(scenario == 1)
        for i in range(m):
            sample = voters
            if scenario % 4 == 2:
                absent = order[i % 3]
                if old[absent-1].weight <= budget:
                    sample = voters - {absent}
            samples.append(ref.Sample(collectors[i % len(collectors)], sample))
        roots, evms = [], []
        bad = set(order[:scenario % 4])
        for r in range(n*l):
            i = ids[r % n]
            if i not in silent:
                missed = i in bad and scenario % 3 == 2 and rng.randrange(3) != 0
                roots.append(ref.Turn(r, i, not missed, rng.choice(collectors) if missed else None))
            if scenario % 5 == 3 and i == order[-1] and i not in silent:
                continue
            evms.append(ref.Turn(r, i, i not in silent | bad))
        ev = ref.summarize(old, samples, roots, evms, n*l, n*l, p)
        classes = ref.classify(old, ev, p)
        offers = tuple(ref.Offer(ref.Seat(i+1, stakes[i]), (rng.randrange(4), rng.randrange(4)),
                                 bool(rng.randrange(5))) for i in range(n, count))
        barred = frozenset(order[-2:]) if scenario % 7 == 4 else frozenset()
        scheduled = tuple((1+k//2, k+1, i) for k, i in enumerate(order[:scenario % 3]))
        exits = tuple((rng.randint(1, 4), i) for i in order[-(scenario % 4):]) if scenario % 4 else ()
        decision = ref.select(old, classes, offers, p, barred, scheduled, exits, double_signed=barred)
        counts[decision.mode.value] += 1
        counts['changed'] += decision.seats != old

        def mask(group):
            return sum(1 << (i-1) for i in group)

        put('BBBHHI', n, count, main, mask(barred), ev.samples, ev.qualifying_weight)
        raw, votes = ref.effective(tuple(s.principal // p.bond_unit for s in old), p)
        for i, s in enumerate(old):
            r = ev.rows[s.identity]
            put('QQIB', s.principal, raw[i], votes[i], dict((i, t) for t, i in exits).get(s.identity, 0))
            put('HHHHHBBIBB', r.included, r.lower.numerator, r.lower.denominator,
                r.upper.numerator, r.upper.denominator, r.root_attempts, r.root_successes,
                r.collector_weight, r.evm_attempts, r.evm_successes)
        for o in offers:
            put('QBBB', o.seat.principal, *o.position, o.eligible)
        put('B', len(scheduled))
        for _, _, i in scheduled:
            put('B', i)
        put('BHHHH', list(ref.Mode).index(decision.mode), mask(classes.healthy),
            mask(classes.poor), mask(classes.unmeasured), mask(classes.silent))
        reasons = dict(decision.departures)
        for i in ids:
            put('BB', classes.poor_duties[i], REASONS.get(reasons.get(i), 0))
        changed = decision.seats != old
        put('B', len(decision.seats) if changed else 0)
        if changed:
            raw, _ = ref.effective(tuple(s.allocation or s.principal // p.bond_unit for s in decision.seats), p)
            for s, y in zip(decision.seats, raw):
                put('BQI', s.identity, y, s.weight)

    for main in (False, True):
        for n in range(4, 17):
            for scenario in range(12):
                start = len(stream)
                case(n, main, scenario)
                stream[start:start] = struct.pack(">H", len(stream)-start)
    print(counts, hashlib.sha256(stream).hexdigest())
    return stream


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bft')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    source = subprocess.check_output(['git', '-C', args.bft, 'show', REV + ':' + SOURCE])
    if hashlib.sha256(source).hexdigest() != HASH:
        raise SystemExit('reference source mismatch')
    model = types.ModuleType('validator_quality_reference')
    exec(compile(source, SOURCE, 'exec'), model.__dict__)
    data = run(model)
    if args.check:
        if data != OUT.read_bytes():
            raise SystemExit('quality differential fixture differs')
    else:
        OUT.write_bytes(data)
