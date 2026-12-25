#!/usr/bin/env bash
# Stage only the signed input corpora. No reference producer runs during replay.
# The configuration, descriptors and pins come from the v1.1 corpus. The transcripts come from the fresh-history corpus, which has the
# same cases with packet version 0x0102, and so do the cases across epochs and by block-hash path.
set -euo pipefail
bft_repo=${1:?usage: stage-flat-vectors.sh /path/to/bft-core}
contracts=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
commit=273bbc18e1dd66da6719b63a964ab24b8b3c1ee6
base=testvectors/nb2-continuation-v1.1
fresh=testvectors/nb2-fresh-history-v1
out="$contracts/test/nb2/flat/generated"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$bft_repo" archive "$commit" "$base" "$fresh" | tar -xf - -C "$tmp"
(
    cd "$tmp/$base"
    printf '%s  MANIFEST\n' 3be02f4163a1a9e06d5b83c0a50ab8468c6a060c1352d3a969a96b477be28034 |
        shasum -a 256 -c -
    shasum -a 256 -c MANIFEST >/dev/null
    cd "$tmp/$fresh"
    printf '%s  MANIFEST\n' 939b26c515f5b5ffebe60681a8f0da2428bbe24cba92344839458b377ce2ffe6 |
        shasum -a 256 -c -
    shasum -a 256 -c MANIFEST >/dev/null
)
python3 - "$tmp/$fresh/transcripts" "$contracts/script/nb2/trust-fixture.py" <<'PY'
import gzip
import json
from pathlib import Path
import runpy
import shutil
import sys

transcripts = Path(sys.argv[1])
trust_table = runpy.run_path(sys.argv[2])["table"]
for scenario in sorted(transcripts.glob("*/trace.bin.gz")):
    with gzip.open(scenario, "rb") as source, scenario.with_suffix("").open("wb") as target:
        shutil.copyfileobj(source, target)
    bundle = scenario.with_name("utb.cbor").read_bytes()
    trust = trust_table("0x" + bundle.hex())
    scenario.with_name("trust.json").write_text(json.dumps(trust))
for outcome in sorted((transcripts / "cold").glob("advance-*/outcome.json")):
    expected = json.loads(outcome.read_text())
    outcome.with_name("event.bin").write_bytes(bytes.fromhex("".join(expected["Topics"]) + expected["Data"]))
PY
rm -rf "${out:?}"
mkdir -p "$out"
rm -rf "${tmp:?}/$base/transcripts"
cp -R "$tmp/$base/." "$out/"
cp -R "$tmp/$fresh/transcripts" "$out/transcripts"
python3 -I "$contracts/script/nb2/stage-fresh.py" "$tmp/$fresh" "$out/fresh"
