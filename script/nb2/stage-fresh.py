#!/usr/bin/env python3
"""Write the bridge vectors of bft-core testvectors/nb2-fresh-history-v1 as flat binary files for the forge tests.

Usage: python3 -I script/nb2/stage-fresh.py VECTOR_DIR OUT_DIR

One file holds one case: length-prefixed fields (u32 length, then the bytes), as in the transcripts' trace.bin. The first five are
the case's id, context, tip (one word), history and refusal (empty when it is accepted).
  lineage/     evidence, verdict, run calldata, run topics, run data
  calls/       calldata, topics, data                      one run or advanceGaps call, session steps included
  settlements/ calldata, before, after, paid               a state is eight words, the current and the previous identifiers
Registry words and history records are written as rows of 32-byte words.
"""
import json
from pathlib import Path
import sys


def word(n):
    return n.to_bytes(32, "big")


def fields(*values):
    out = b""
    for v in values:
        v = v.encode() if isinstance(v, str) else v
        out += len(v).to_bytes(4, "big") + v
    return out


def hexed(case, key):
    return bytes.fromhex(case.get(key, ""))


def state(s):
    if s is None:
        return b""
    words = b"".join(word(int(s[k])) for k in ("deposits", "segment", "population", "liability", "vaultBalance", "recipientBalance"))
    return words + bytes.fromhex(s["head"] + s["previousHead"] + "".join(s["current"]) + "".join(s["previous"]))


def main():
    source, out = Path(sys.argv[1]), Path(sys.argv[2])
    lineage, recovery = (json.loads((source / f"{n}.json").read_text()) for n in ("lineage", "recovery"))
    assert lineage["registries"] == recovery["registries"] and lineage["contexts"] == recovery["contexts"]
    for name in ("lineage", "calls", "settlements", "registry", "history", "contexts"):
        (out / name).mkdir(parents=True, exist_ok=True)

    for c in lineage["contexts"]:
        (out / "contexts" / f"{c['id']}.bin").write_bytes(fields(*(hexed(c, k) for k in (
            "gamma", "domain", "generationSalt", "pins", "recovery", "recoveryRuntimeHash", "vault"))))
    for r in lineage["registries"]:
        rows = b"".join(hexed(w, "slot") + hexed(w, "value") for w in r["words"])
        (out / "registry" / f"{r['tip']}.bin").write_bytes(rows)
    for h in lineage["histories"] + recovery["histories"]:
        rows = b"".join(word(r["epoch"]) + hexed(w, "slot") + hexed(w, "value") for r in h["records"] for w in r["words"])
        (out / "history" / f"{h['id']}.bin").write_bytes(rows)

    for i, c in enumerate(lineage["cases"]):
        run = c["run"]
        assert c.get("refusal") == run.get("refusal")
        (out / "lineage" / f"{i:03}.bin").write_bytes(fields(
            c["id"], c["context"], word(c["tip"]), c["history"], c.get("refusal", ""), hexed(c, "evidence"),
            hexed(c, "verdict"), hexed(run, "calldata"), hexed(run, "topics"), hexed(run, "data")))

    calls = [(f"{s['id']}#{i}", s, step) for s in recovery["sessions"] for i, step in enumerate(s["steps"])]
    calls += [(c["id"], c, c) for c in recovery["runs"] + recovery["advances"]]
    for i, (name, where, c) in enumerate(calls):
        (out / "calls" / f"{i:03}.bin").write_bytes(fields(
            name, where["context"], word(c["tip"]), where["history"], c.get("refusal", ""), hexed(c, "calldata"),
            hexed(c, "topics"), hexed(c, "data")))

    for i, c in enumerate(recovery["settlements"]):
        paid = c.get("paid")
        (out / "settlements" / f"{i:03}.bin").write_bytes(fields(
            c["id"], c["context"], word(c["tip"]), c["history"], c.get("refusal", ""), hexed(c, "calldata"),
            state(c["before"]), state(c.get("after")),
            b"" if paid is None else bytes.fromhex(paid["redemptionId"] + "00" * 12 + paid["recipient"]) + word(int(paid["amount"]))))


if __name__ == "__main__":
    main()
