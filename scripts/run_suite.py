"""Runs vectors/negative_vectors.json against the unmutated verifiers and against the mutant each vector was made for.

Expects: original rejects, mutant accepts. Uses the work copies the *_mutants.py scripts left behind.
Usage: python run_suite.py
"""
from config import ROOT
import csv
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import falcon_mutants as F
import lms_mutants as L
import mldsa_mutants as M

HERE = ROOT
ALIAS = {"ctx_len": ["ctx_len", "ctx_256"]}


def one(v, mid):
    if v["scheme"] in ("LMS", "HSS"):
        d = L.WORK / mid
        (d / "test/vectors/witness.json").write_text(json.dumps(dict(
            pub=v["publicKey"], msg=v["message"], sig=v["signature"], hss=v["scheme"] == "HSS")))
        ok, log = L.run([L.FORGE, "test", "--match-path", "test/Witness.t.sol"], d)
        if "spec accepts" in log:
            return "SPEC ACCEPTS"
    elif v["scheme"] == "Falcon-512":
        d = F.WORK / mid
        (d / "test/witness.json").write_text(json.dumps(dict(
            msg=v["message"], salt=v["salt"], s2=[int(x, 16) for x in v["s2"]], ntth=[int(x, 16) for x in v["ntth"]])))
        ok, log = F.run([F.FORGE, "test", "--match-test", "test_witness"], d)
    else:
        d = M.WORK / mid
        (d / "test/mldsa/witness.json").write_text(json.dumps(dict(
            pk=v["publicKey"], ctx=v["context"], msg=v["message"], sig=v["signature"])))
        ok, log = M.run([M.FORGE, "test", "--match-path", "test/Witness.t.sol"], d)
    if "invalid salt length" in log:
        return "reverts"
    if "verifier rejects" not in log and not ok:
        return "ERROR"
    return "accepts" if ok else "rejects"


def family(vs):
    rows = []
    for v in vs:
        row = dict(scheme=v["scheme"], vector=v["id"], original=one(v, "none"))
        work = L.WORK if v["scheme"] in ("LMS", "HSS") else F.WORK if v["scheme"] == "Falcon-512" else M.WORK
        row["mutant"] = " ".join(f"{m}:{one(v, m) if (work / m).exists() else 'work copy not kept'}"
                                 for m in ALIAS.get(v["id"], [v["id"]]))
        rows.append(row)
        print(row, flush=True)
    return rows


def main():
    vs = json.loads((HERE / "vectors/negative_vectors.json").read_text())
    groups = [[v for v in vs if v["scheme"] in g] for g in (("LMS", "HSS"), ("Falcon-512",), ("ML-DSA-44",))]
    # ETHFALCON vectors run in census_zknox_ethfalcon.py
    with ThreadPoolExecutor(2) as ex:
        rows = sum(ex.map(family, groups), [])
    with open(HERE / "results/suite.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["scheme", "vector", "original", "mutant"])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
