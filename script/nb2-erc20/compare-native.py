#!/usr/bin/env python3
"""Compare the pinned UCT artifact creation code and runtime templates."""

import json
from pathlib import Path
import subprocess
import sys

NATIVE = ["FlatReceipts", "FlatLineage", "NativeBridgeVerifier11", "NativeBridgeRecovery11",
          "NativeBridgeVault11", "NativeBridgeVault11Ordinary"]
BUILD = Path(__file__).resolve().parents[1] / "nb2" / "build-artifacts.sh"


def main():
    base, candidate = map(Path, sys.argv[1:])
    old, new = (
        json.loads(subprocess.check_output(["bash", BUILD, checkout], text=True))
        for checkout in (base, candidate)
    )
    result = {}
    for name in NATIVE:
        if old[name] != new[name]:
            raise SystemExit(f"UCT artifact drift in {name}")
        result[name] = dict(zip(("bytecode", "deployedBytecode"), new[name], strict=True))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
