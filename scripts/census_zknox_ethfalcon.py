"""Runs vectors made for Keccak hashing against ZKNOX_ethfalcon, the Keccak variant of ETHFALCON at 78e591f.

Same inputs as the ETHFALCON records of vectors/negative_vectors.json, plus honest controls and a coefficient probe.
Usage: python census_zknox_ethfalcon.py
"""
from config import ROOT, TOOLS
import csv
import json
import re
import subprocess
from pathlib import Path

import census_falcon_others as K
import falcon_mutants as F

HERE = ROOT
WORK = TOOLS / "build/census/zknox_falcon"
TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;
import {Test} from "forge-std/Test.sol";
import "../src/ZKNOX_ethfalcon.sol";
import "../src/ZKNOX_NTT_falcon.sol";
contract CensusEthTest is Test {
    function test_census() public {
        ZKNOX_ethfalcon v = new ZKNOX_ethfalcon();
        string memory j = vm.readFile("test/census_eth.json");
        string[] memory ids = vm.parseJsonStringArray(j, ".ids");
        for (uint256 i = 0; i < ids.length; i++) {
            string memory p = string.concat(".c", vm.toString(i));
            uint256[] memory ntth = _ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(vm.parseJsonUintArray(j, string.concat(p, ".h"))));
            string memory r = "reverts";
            try v.verify(vm.parseJsonBytes(j, string.concat(p, ".m")), vm.parseJsonBytes(j, string.concat(p, ".t")),
                vm.parseJsonUintArray(j, string.concat(p, ".s")), ntth) returns (bool ok) { r = ok ? "accepts" : "rejects"; } catch {}
            emit log_string(string.concat("RESULT ", ids[i], " ", r));
        }
    }
}
"""


def main():
    a, b, _, evil = K.make()
    cases = K.keccak_cases(K.ethfalcon_stream, a, b, b"pay the owner".ljust(32, b"\0"), evil)
    doc = {f"c{i}": dict(m=K.hx(m), t=K.hx(t), s=[hex(x) for x in K.words(s)], h=[int(x) for x in h])
           for i, (_, m, t, s, h) in enumerate(cases)}
    (WORK / "test/census_eth.json").write_text(json.dumps(dict(ids=[c[0] for c in cases], **doc)))
    (WORK / "test/CensusEth.t.sol").write_text(TEST)
    p = subprocess.run([F.FORGE, "test", "--match-path", "test/CensusEth.t.sol", "-vv"], cwd=WORK, capture_output=True,
                       text=True, encoding="utf-8", errors="replace", timeout=280)
    log = p.stdout + p.stderr
    (HERE / "results/census_zknox_ethfalcon.log").write_text(log, encoding="utf-8")
    rows = [dict(target="ZKNOX ETHFALCON 78e591f ethfalcon", vector=v, outcome=o) for v, o in re.findall(r"RESULT (\S+) (\S+)", log)]
    with open(HERE / "results/census_zknox_ethfalcon.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)
    print("\n".join(f"{r['vector']:20} {r['outcome']}" for r in rows) or log[-2500:])


if __name__ == "__main__":
    main()
