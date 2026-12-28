"""The repositories' own forge tests on the survivors of quantum and tetration. ColdAI has no test of its verifier; Atlas's cases are in holdout.py.
Usage: python holdout_suite.py     Writes results/holdout_<target>_suite.csv"""
import csv
import re
import shutil

import auto_mutants as A
import holdout as H

TESTS = dict(quantum=("QuantumAccount", ["Falcon_shakeTest9.t.sol"], "test/Falcon_shakeTest9.t.sol"),
             tetration=("falcon-solidity", ["Falcon.t.sol", "test_vuln.t.sol"], "test/{Falcon,test_vuln}.t.sol"))

for name, (repo, files, match) in TESTS.items():
    t = H.ready(name)
    d = H.WORK / f"{name}_suite"
    shutil.copytree(t["base"], d, dirs_exist_ok=True)
    shutil.copytree(A.K.FORGE_STD, d / "lib/forge-std", dirs_exist_ok=True)
    for f in files:
        (d / "test" / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(H.SRC / repo / "test" / f, d / "test" / f)
    if name == "quantum":
        # the tests do not build at this commit: one of the three calls functions that its mock file no longer has. The other two, on valid signatures, are kept.
        f = d / "test/Falcon_shakeTest9.t.sol"
        x = f.read_text(encoding="utf-8")
        i, j = x.index("    // test decoding of packed public key"), x.index("    // test signature verification")
        x = x[:i] + x[j:]
        for y in ('import {MockFalconData} from "./mocks/MockFalconData.sol";', "MockFalconData mockData;", "mockData = new MockFalconData();"):
            assert x.count(y) == 1
            x = x.replace(y, "")
        f.write_text(x, encoding="utf-8")

    def run(text):
        (d / t["file"]).write_text(text, encoding="utf-8")
        ok, log = A.F.run([A.F.FORGE, "test", "--threads", "2", "--match-path", match], d, 300)
        failed = sorted(set(re.findall(r"(?m)^\[FAIL.*\] (\w+)\(", log)))
        return "pass" if ok else "fail" if failed else "no answer: " + log[-300:], failed

    first = run((t["base"] / t["file"]).read_text(encoding="utf-8"))
    print(name, "original", first, flush=True)
    assert first[0] == "pass"
    keep = {r["id"] for r in csv.DictReader(open(H.HERE / f"results/holdout_{name}.csv", encoding="utf-8")) if r["status"] == "ran" and r["failed_valid"] == "0"}
    with open(H.HERE / f"results/holdout_{name}_suite.csv", "w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(["id", "suite", "failed_tests"])
        for p in A.mutants(t):
            if f"{name}-{p[6]}" in keep:
                st, failed = run(p[5])
                w.writerow([f"{name}-{p[6]}", st, " ".join(failed)])
                print(p[6], st, failed, flush=True)
