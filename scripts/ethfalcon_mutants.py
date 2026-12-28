"""Checks that each ETHFALCON vector is accepted by a copy of ZKNOX_ethfalcon with the matching defect.

These four edits are not among the paper's 30 mutants; official vectors and suites are not run on them.
Usage: python ethfalcon_mutants.py   (after census_zknox_ethfalcon.py, which writes the inputs)
"""
from config import TOOLS
import csv
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import census_zknox_ethfalcon as C
import falcon_mutants as F

WORK = TOOLS / "build/mutants_ethfalcon"
EDITS = {
    "norm_wrap32": ("src/ZKNOX_falcon_core.sol", "iszero(gt(norm, sigBound))", "iszero(gt(and(norm, 0xffffffff), sigBound))"),
    "s2_norm_dropped": ("src/ZKNOX_falcon_core.sol", "norm := add(norm, mul(centered, centered))", ""),
    "reject_5q": ("src/ZKNOX_HashToPoint.sol", "if lt(chunk, kq) {", "if lt(chunk, add(kq, 1)) {"),
    "salt_shift": ("src/ZKNOX_ethfalcon.sol", 'if (salt.length != 40) {\n            revert("invalid salt length");', "if (false) {"),
}


def run(mid):
    d, (file, old, new) = WORK / mid, EDITS[mid]
    for part in ("src", "lib"):
        shutil.copytree(C.WORK / part, d / part, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git"))
    (d / "test").mkdir(exist_ok=True)
    for f in ("foundry.toml", "test/census_eth.json"):
        shutil.copy(C.WORK / f, d / f)
    (d / "test/CensusEth.t.sol").write_text(C.TEST)
    s = (C.WORK / file).read_text(encoding="utf-8")
    assert s.count(old) == 1, (mid, s.count(old))
    (d / file).write_text(s.replace(old, new), encoding="utf-8")
    p = subprocess.run([F.FORGE, "test", "--threads", "1", "--match-path", "test/CensusEth.t.sol", "-vv"], cwd=d,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=280)
    got = dict(re.findall(r"RESULT (\S+) (\S+)", p.stdout))
    return mid, got or (p.stdout + p.stderr)[-1500:]


if __name__ == "__main__":
    rows = []
    with ThreadPoolExecutor(2) as ex:
        for mid, got in ex.map(run, EDITS):
            print(mid, got)
            if isinstance(got, dict):
                rows += [dict(mutant=mid, vector=v, outcome=o) for v, o in got.items()]
    with open(C.HERE / "results/ethfalcon_mutants.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["mutant", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)
