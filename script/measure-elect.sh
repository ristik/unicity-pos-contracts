#!/usr/bin/env bash
# Cold registry trials. The retired policy-only ElectGas value cannot represent
# the separate gate, evidence and publication calls of this generation.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 3 || $1 != 20 || $2 != 1 || ! $3 =~ ^([4-9]|1[0-6])$ ]]; then
  echo "usage: $0 20 1 SEATS  (4 through 16)" >&2
  exit 2
fi
measure() {
  QUALITY_SEATS="$3" QUALITY_MIXED="$1" forge test --match-path test/vr/quality/QualityRegistry.t.sol \
    --match-test "$2" -vvvv | python3 -c '
import json, re, sys
mixed, seats = sys.argv[1:]
cases = re.split(r"^\[PASS\] test_cold", sys.stdin.read(), flags=re.M)[1:]
if len(cases) != (1 if mixed == "true" else 2):
    sys.exit("missing cold registry trial")
for trial in cases:
    result = {"seats": int(seats), "offers": 20, "lots": 1, "changes": 32,
              "trial": "mixed" if mixed == "true" else trial.split("(")[0]}
    for phase, gas in re.findall(r"^  cold (.+) gas: (\d+)", trial, re.M):
        result[phase.replace(" ", "_")] = int(gas)
    for name, call in (("adapter", "0xff0{37}7::electWithQuality"), ("engine", "QualitySelectionEngine::select")):
        gas, = re.findall(r"\[(\d+)\] " + call + r"\(", trial, re.I)
        result[name] = int(gas)
    if not {"gate", "evidence_entry"} <= result.keys():
        sys.exit("missing measured phase")
    print(json.dumps(result, sort_keys=True))
' "$1" "$3"
}
measure false test_cold "$3"
if [[ $3 == 16 ]]; then
  measure true test_coldRejectedTrials 16
fi
