"""Runs the Falcon-512 negative vectors against the five SHAKE Falcon-512 verifiers of ZKNOX ETHFALCON at 78e591f.

falcon8 is the verifier the vectors were made on; the other four take the key in the plain NTT form, built on chain
from h. Two honest signatures (32-byte and 94-byte message) are the positive control.
Usage: python census_zknox_falcon.py
"""
from config import ROOT, TOOLS
import csv
import json
import re
import subprocess
from pathlib import Path

import falcon_mutants as F
from falcon_signer import FalconSigner

HERE = ROOT
WORK = TOOLS / "build/census/zknox_falcon"


def main():
    signer = FalconSigner(512, bytes(32))
    words = lambda b: [int.from_bytes(b[i:i + 32], "big") for i in range(0, len(b), 32)]
    vs = [v for v in json.loads((HERE / "vectors/negative_vectors.json").read_text()) if v["scheme"] == "Falcon-512"]
    assert all([int(x, 16) for x in v["ntth"]] == words(signer.key) for v in vs), "suite key is not the seed-0 key"
    cases = [(v["id"], v["message"], v["salt"], [int(x, 16) for x in v["s2"]]) for v in vs]
    for name, msg in (("control_valid_32", b"pay the owner".ljust(32, b"\0")), ("control_valid_94", b"pay the owner".ljust(94, b"\0"))):
        sig = signer.sign(msg)
        cases.append((name, "0x" + msg.hex(), "0x" + sig[:40].hex(), words(sig[40:])))
    # probe, not a suite vector: the 32-byte control with q added to the lowest 16-bit field of s2
    name, msg, salt, s2 = cases[-2]
    assert s2[0] & 0xFFFF < 65536 - F.Q
    cases.append(("probe_s2_plus_q", msg, salt, [s2[0] + F.Q, *s2[1:]]))
    doc = dict(h=[int(x) for x in signer.h], ntth8=words(signer.key), ids=[c[0] for c in cases],
               msgs=[c[1] for c in cases], salts=[c[2] for c in cases], s2=[c[3] for c in cases])
    (WORK / "test/census.json").write_text(json.dumps(doc))
    p = subprocess.run([F.FORGE, "test", "--match-path", "test/Census.t.sol", "-vv"], cwd=WORK,
                       capture_output=True, text=True, timeout=1800)
    log = p.stdout + p.stderr
    (HERE / "results/census_zknox_falcon.log").write_text(log)
    rows = [dict(target=f"ZKNOX ETHFALCON 78e591f {t}", vector=i, outcome=o)
            for t, i, o in re.findall(r"RESULT (\S+) (\S+) (\S+)", log)]
    with open(HERE / "results/census_zknox_falcon.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r["target"].split()[-1], r["vector"], r["outcome"])
    if not rows:
        print(log[-3000:])


if __name__ == "__main__":
    main()
