"""Runs the ML-DSA-44 negative vectors against ZKNOX ETHDILITHIUM (ZKNOX_dilithium.sol, FIPS 204 mode) at 742604e.

The verifier takes the expanded key, so each raw key is expanded first. Two honest signatures are the positive control.
Usage: python census_zknox_mldsa.py
"""
from config import FORGE, ROOT, TOOLS
import csv
import json
import re
import subprocess
import sys
from pathlib import Path

from mldsa65 import expand  # noqa: E402

HERE = ROOT
WORK = TOOLS / "build/census/zknox_mldsa"


def main():
    vs = [v for v in json.loads((HERE / "vectors/negative_vectors.json").read_text()) if v["scheme"] == "ML-DSA-44"]
    by = {v["id"]: v for v in vs}
    cases = [(v["id"], v["publicKey"], v["context"], v["message"], v["signature"]) for v in vs]
    s = by["sig_len"]
    cases.append(("control_valid", s["publicKey"], "0x", s["message"], s["signature"][:-2]))
    c = by["ctx_len"]
    cases.append(("control_wrong_msg", s["publicKey"], "0x", c["message"] + "00", s["signature"][:-2]))
    doc = dict(ids=[x[0] for x in cases],
               pks=["0x" + expand(bytes.fromhex(x[1][2:])).hex() for x in cases],
               ctxs=[x[2] for x in cases], msgs=[x[3] for x in cases], sigs=[x[4] for x in cases])
    (WORK / "test/KAT/census.json").write_text(json.dumps(doc))
    p = subprocess.run([FORGE, "test", "--match-path", "test/Census.t.sol", "-vv"], cwd=WORK,
                       capture_output=True, text=True, timeout=1800)
    log = p.stdout + p.stderr
    (HERE / "results/census_zknox_mldsa.log").write_text(log)
    rows = [dict(target="ZKNOX ETHDILITHIUM 742604e", vector=i, outcome=o)
            for i, o in re.findall(r"RESULT (\S+) (\S+)", log)]
    with open(HERE / "results/census_zknox_mldsa.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r)
    if not rows:
        print(log[-3000:])


if __name__ == "__main__":
    main()
