"""Convert the shared validator quality vectors of bft-core for QualityVectors.t.sol.

Usage: python3 script/quality-vectors.py /path/to/bft-core [--check]
Every accepted case keeps its two records, the committee weights and the expected election mode
and service classes. Of the refused cases it keeps those with a wrong mask of counted members.
"""
import argparse
import hashlib
import json
from pathlib import Path

SOURCE = 'core/continuity/testdata/validator_quality/vectors.json'
HASH = '44548b0aebd9eadb43c77c8822075a71d7018ad0d7953a3bc0b6ebc37e31c5df'
OUT = Path(__file__).resolve().parents[1] / 'test/p85/fixtures/quality-vectors.json'
MODES = ('Hold', 'Routine', 'EmergencyRepair')
CLASSES = ('healthy', 'poor', 'unmeasured', 'silent')


def scope(record):
    """The context that the host authenticates, read from the header of the summary."""
    i = 1
    for _ in range(7):
        i += {24: 2, 25: 3, 26: 5, 27: 9}.get(record[i], 1)
    i += 2 if record[i] == 0x58 else 3
    s = record[i:]
    number = lambda at: int.from_bytes(s[at:at + 8], 'big')
    return dict(profile=s[0], rootEpoch=number(1), shardEpoch=number(9), round=number(17),
                digest='0x' + s[25:57].hex())


def convert(data):
    out = []
    for case in data['cases']:
        given, want = case['input'], case['expect']
        refused = given['id'].startswith('codec-mask-')
        if want['evidence'] is None and not refused:
            continue
        source = given['authorization'] if refused else want
        previous, current = (bytes.fromhex(source[k][2:]) for k in ('previous', 'current'))
        seats = lambda s: [int(x['weight']) for x in s]
        row = dict(id=given['id'], refused=refused, stat='0x' + hashlib.sha256(previous + current).hexdigest(),
                   pair='0x' + (len(previous).to_bytes(2, 'big') + previous + current).hex(),
                   previous=scope(previous), current=scope(current), weights=seats(given['old']),
                   priorWeights=seats(given['context']['previousSeats'] or given['old']))
        if not refused:
            row.update(counted=int(want['evidence']['counted']), mode=MODES.index(want['assessment']['mode']),
                       **{k: int(want['assessment'][k]) for k in CLASSES})
        out.append(row)
    return (json.dumps(dict(source=HASH, cases=out), separators=(',', ':'), sort_keys=True) + '\n').encode()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bft')
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    raw = (Path(args.bft) / SOURCE).read_bytes()
    if hashlib.sha256(raw).hexdigest() != HASH:
        raise SystemExit('shared vectors differ from the pinned ones')
    data = convert(json.loads(raw))
    if args.check:
        if data != OUT.read_bytes():
            raise SystemExit('converted quality vectors differ')
    else:
        OUT.write_bytes(data)
