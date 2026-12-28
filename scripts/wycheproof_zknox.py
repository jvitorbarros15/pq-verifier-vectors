"""Runs Project Wycheproof's ML-DSA verify vectors against ZKNOX ETHDILITHIUM at 742604e (ML-DSA-44, 65 and 87).

The contracts take an expanded key, so the vectors with a public key of the wrong length cannot be applied.
Usage: python wycheproof_zknox.py
"""
from config import FORGE, TOOLS
import csv
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from mldsa65 import expand  # noqa: E402

from wycheproof_mldsa import CHUNK, FORGE, HERE, load

PK_LEN = {44: 1312, 65: 1952, 87: 2592}
TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;
import {Test} from "forge-std/Test.sol";
import {CONTRACT} from "../src/CONTRACT.sol";
import {F1600Helper} from "./F1600Helper.sol";
contract WycheproofTest is Test {
    function go(uint256 c) internal {
        CONTRACT d = new CONTRACT(F1600Helper.deploy(vm));
        string memory j = vm.readFile(string.concat("test/KAT/wp_", vm.toString(c), ".json"));
        uint256[] memory ids = vm.parseJsonUintArray(j, ".ids");
        bytes[] memory pk = vm.parseJsonBytesArray(j, ".pk");
        bytes[] memory ctx = vm.parseJsonBytesArray(j, ".ctx");
        bytes[] memory m = vm.parseJsonBytesArray(j, ".msg");
        bytes[] memory sig = vm.parseJsonBytesArray(j, ".sig");
        for (uint256 i; i < ids.length; ++i) {
            string memory r = "revert";
            try d.verify(pk[i], m[i], sig[i], ctx[i]) returns (bool ok) { r = ok ? "accept" : "reject"; } catch {}
            emit log_string(string.concat("RESULT ", vm.toString(ids[i]), " ", r));
        }
    }
FNS}
"""


def one(n, cases, chunks):
    tag = "" if n == 44 else str(n)
    work, contract = TOOLS / f"build/census/zknox_mldsa{tag}", f"ZKNOX_dilithium{tag}"
    want, nums, cache = {}, [], {}
    for (s, c), doc in chunks.items():
        if s != n:
            continue
        d = json.loads(doc)
        keep = [i for i, p in enumerate(d["pk"]) if len(p) == 2 + 2 * PK_LEN[n]]
        d = {k: [v[i] for i in keep] for k, v in d.items()}
        for p in set(d["pk"]):
            if p not in cache:
                cache[p] = "0x" + expand(bytes.fromhex(p[2:])).hex()
        d["pk"] = [cache[p] for p in d["pk"]]
        want.update({i: cases[n, i] for i in d["ids"]})
        if keep:
            (work / f"test/KAT/wp_{c}.json").write_text(json.dumps(d))
            nums.append(c)
    fns = "".join(f"    function test_{c}() public {{ go({c}); }}\n" for c in nums)
    (work / "test/Wycheproof.t.sol").write_text(TEST.replace("CONTRACT", contract).replace("FNS", fns))
    p = subprocess.run([FORGE, "test", "--match-path", "test/Wycheproof.t.sol", "-vv", "--gas-limit",
                        "1000000000000", "--memory-limit", "4000000000"], cwd=work, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=560)
    log = p.stdout + p.stderr
    return n, contract, want, {int(a): o for a, o in re.findall(r"RESULT (\d+) (\w+)", log)}, log


def main():
    cases, chunks = load()
    with ThreadPoolExecutor(3) as ex:
        res = list(ex.map(lambda n: one(n, cases, chunks), PK_LEN))
    rows = []
    for n, contract, want, got, log in res:
        wrong = [i for i, t in want.items() if (got.get(i) == "accept") != (t["result"] == "valid")]
        missing = len(want) - len(got)
        print(f"{contract}: {len(want)} applicable of {sum(k[0] == n for k in cases)}, {missing} without an answer, "
              f"{len(wrong)} wrong, {sum(o == 'revert' for o in got.values())} by revert")
        if missing:
            print(log[-1500:])
        for i in wrong[:12]:
            print(f"    tc{i} expected {want[i]['result']}, got {got.get(i)}: {want[i]['comment']} {want[i]['flags']}")
        rows += [dict(target=contract, tcId=i, expected=t["result"], outcome=got.get(i, "none")) for i, t in want.items()]
    with open(HERE / "results/wycheproof_zknox.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "tcId", "expected", "outcome"])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
