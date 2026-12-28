"""Runs Project Wycheproof's ML-DSA verify vectors against SKALE's verifier and every ML-DSA mutant.

A mutant is killed when at least one vector gets an answer other than the expected one.
Vectors: C2SP/wycheproof cb2308f, testvectors_v1/mldsa_{44,65,87}_verify_test.json.
Usage: python wycheproof_mldsa.py
"""
from config import FORGE, TOOLS
import csv
import json
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from mldsa_mutants import BASE, FORGE, HERE, MUTANTS, MUTANTS_P2, MUTANTS_P3, SRC, run

VEC = TOOLS / "src/wycheproof"
WORK = TOOLS / "build/mutants_mldsa_wycheproof"
CHUNK = 20
TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {Test} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {ML_DSA_44, ML_DSA_65, ML_DSA_87} from "../src/IMLDSAVerifier.sol";
import {MLDSA} from "../src/MLDSA.sol";
contract H {
    function v(uint256 n, bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external view returns (bool) {
        return MLDSA.verifyWithContext(n == 44 ? ML_DSA_44 : n == 65 ? ML_DSA_65 : ML_DSA_87, pk, ctx, m, sig);
    }
}
contract Wycheproof is Test {
    function go(uint256 n, uint256 c) internal {
        string memory j = vm.readFile(string.concat("test/mldsa/wp/", vm.toString(n), "_", vm.toString(c), ".json"));
        H h = new H();
        uint256[] memory ids = vm.parseJsonUintArray(j, ".ids");
        bytes[] memory pk = vm.parseJsonBytesArray(j, ".pk");
        bytes[] memory ctx = vm.parseJsonBytesArray(j, ".ctx");
        bytes[] memory m = vm.parseJsonBytesArray(j, ".msg");
        bytes[] memory sig = vm.parseJsonBytesArray(j, ".sig");
        for (uint256 i; i < ids.length; ++i) {
            string memory o = "revert";
            try h.v(n, pk[i], ctx[i], m[i], sig[i]) returns (bool r) { o = r ? "accept" : "reject"; } catch {}
            console2.log(string.concat("RESULT ", vm.toString(n), " ", vm.toString(ids[i]), " ", o));
        }
    }
%s}
"""


def load():
    cases, chunks = {}, {}
    for n in (44, 65, 87):
        rows = []
        for g in json.loads((VEC / f"mldsa_{n}_verify_test.json").read_text(encoding="utf-8"))["testGroups"]:
            for t in g["tests"]:
                cases[n, t["tcId"]] = dict(t, set=n)
                rows.append((t["tcId"], g["publicKey"], t.get("ctx", ""), t["msg"], t["sig"]))
        for c in range(0, len(rows), CHUNK):
            ids, pk, ctx, msg, sig = zip(*rows[c:c + CHUNK])
            hexed = [["0x" + x for x in col] for col in (pk, ctx, msg, sig)]
            chunks[n, c // CHUNK] = json.dumps(dict(ids=ids, pk=hexed[0], ctx=hexed[1], msg=hexed[2], sig=hexed[3]))
    return cases, chunks


def evaluate(name, mutant, cases, chunks):
    mid, desc, old, new = mutant
    d = WORK / name
    shutil.copytree(BASE, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("out", "cache", "desktop.ini"))
    if not (d / "lib").exists():
        shutil.copytree(str(TOOLS / "src/skale/lib"), d / "lib")
    s = (BASE / SRC).read_text(encoding="utf-8")
    if old is not None:
        for o, n in (old if isinstance(old, list) else [(old, new)]):
            assert s.count(o) == 1, (mid, o[:40])
            s = s.replace(o, n)
    (d / SRC).write_text(s, encoding="utf-8")
    (d / "test/mldsa/wp").mkdir(exist_ok=True)
    for (n, c), doc in chunks.items():
        (d / f"test/mldsa/wp/{n}_{c}.json").write_text(doc)
    fns = "".join(f"    function test_{n}_{c}() public {{ go({n}, {c}); }}\n" for n, c in chunks)
    (d / "test/Wycheproof.t.sol").write_text(TEST % fns)
    ok, log = run([FORGE, "test", "--match-path", "test/Wycheproof.t.sol", "-vv", "--gas-limit", "1000000000000",
                   "--memory-limit", "2000000000"], d)
    got = {(int(a), int(b)): o for a, b, o in re.findall(r"RESULT (\d+) (\d+) (\w+)", log)}
    if len(got) != len(cases):
        return name, desc, None, log[-1500:]
    wrong = [(k, got[k]) for k, t in cases.items() if (got[k] == "accept") != (t["result"] == "valid")]
    return name, desc, wrong, got


def main():
    cases, chunks = load()
    jobs = [("none", MUTANTS[0])] + [(f"{ph}_{m[0]}", m) for ph, ms in (("p1", MUTANTS), ("p2", MUTANTS_P2),
                                                                     ("p3", MUTANTS_P3)) for m in ms[1:]]
    if len(sys.argv) > 1:
        jobs = [j for j in jobs if j[0] in sys.argv[1:]]
    with ThreadPoolExecutor(7) as ex:
        res = list(ex.map(lambda j: evaluate(*j, cases, chunks), jobs))
    out = []
    for name, desc, wrong, extra in res:
        if wrong is None:
            print(name, "INCOMPLETE", extra)
            continue
        print(f"{name}: {len(cases)} vectors, {len(wrong)} wrong answers -> {'KILLED' if wrong else 'survives'}")
        for (n, tc), o in wrong[:6]:
            t = cases[n, tc]
            print(f"    ML-DSA-{n} tc{tc} expected {t['result']}, got {o}: {t['comment']} {t['flags']}")
        out.append(dict(id=name, change=desc, vectors=len(cases), wrong=len(wrong), killed=bool(wrong),
                        cases=" ".join(f"{n}:{tc}" for (n, tc), _ in wrong)))
    with open(HERE / "results/wycheproof_mldsa.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["id", "change", "vectors", "wrong", "killed", "cases"])
        w.writeheader()
        w.writerows(out)


if __name__ == "__main__":
    main()
