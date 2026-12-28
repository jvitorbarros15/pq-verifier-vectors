"""Runs ML-DSA negative cases against ZKNOX ETHDILITHIUM at 742604e: ZKNOX_dilithium65 (FIPS 204 ML-DSA-65).

One honest signature (empty context) is made with OpenSSL; every negative case is a format transform of it or a
change of message or context. The verifier takes the expanded key. census_zknox_mldsa87.py reuses run() for ML-DSA-87.
Usage: python census_zknox_mldsa65.py
"""
from config import FORGE, ROOT, TOOLS
import csv
import json
import re
import subprocess
import sys
from pathlib import Path

from mldsa65 import Signer, expand  # noqa: E402

HERE = ROOT
KEYS = TOOLS / "build/mutants_mldsa_signer"
SEED = bytes(range(32))

TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

import {Test} from "forge-std/Test.sol";
import {CONTRACT} from "../src/CONTRACT.sol";
import {F1600Helper} from "./F1600Helper.sol";

contract CensusTest is Test {
    function test_census() public {
        CONTRACT d = new CONTRACT(F1600Helper.deploy(vm));
        string memory j = vm.readFile("test/KAT/census.json");
        string[] memory ids = vm.parseJsonStringArray(j, ".ids");
        bytes memory pk = vm.parseJsonBytes(j, ".pk");
        bytes[] memory ctxs = vm.parseJsonBytesArray(j, ".ctxs");
        bytes[] memory msgs = vm.parseJsonBytesArray(j, ".msgs");
        bytes[] memory sigs = vm.parseJsonBytesArray(j, ".sigs");
        for (uint256 i = 0; i < ids.length; i++) {
            string memory r;
            try d.verify(pk, msgs[i], sigs[i], ctxs[i]) returns (bool ok) {
                r = ok ? "accepts" : "rejects";
            } catch {
                r = "reverts";
            }
            emit log_string(string.concat("RESULT ", ids[i], " ", r));
        }
    }
}
"""


def build(sig, msg, omega, k):
    hint = sig[-(omega + k):]
    ends = list(hint[omega:])
    row = next((i for i in range(k) if ends[i] - (ends[i - 1] if i else 0) >= 2), None)
    if row is None or ends[-1] >= omega:
        return None
    a = ends[row - 1] if row else 0
    with_hint = lambda h: sig[:-(omega + k)] + bytes(h)
    swap = bytearray(hint); swap[a], swap[a + 1] = swap[a + 1], swap[a]
    dup = bytearray(hint); dup[a + 1] = dup[a]
    tail = bytearray(hint); tail[omega - 1] = 1
    return [("control_valid", msg, sig, b""), ("control_wrong_msg", msg + b"!", sig, b""),
            ("sig_len", msg, sig + b"\0", b""), ("ctx_dropped", msg, sig, b"bridge-B"),
            ("ctx_len", msg, sig, b"\x41" * 256), ("hint_order", msg, with_hint(swap), b""),
            ("hint_dup", msg, with_hint(dup), b""), ("hint_tail", msg, with_hint(tail), b""),
            # harness probes: a signature of the right length that is all zero
            ("probe_zero_sig", msg, bytes(len(sig)), b"")]


def run(name, omega, k):
    tag = name[-2:]
    contract, work = f"ZKNOX_dilithium{tag}", TOOLS / f"build/census/zknox_mldsa{tag}"
    KEYS.mkdir(parents=True, exist_ok=True)
    signer = Signer(SEED, KEYS, name)
    for n in range(100):
        msg = b"pay the owner" + (b" %d" % n if n else b"")
        cases = build(signer.sign(msg), msg, omega, k)
        if cases:
            break
    print("message", msg, "seed", SEED.hex())
    hx = lambda b: "0x" + b.hex()
    (work / "test/KAT/census.json").write_text(json.dumps(dict(
        pk=hx(expand(signer.pk)), ids=[c[0] for c in cases], msgs=[hx(c[1]) for c in cases],
        sigs=[hx(c[2]) for c in cases], ctxs=[hx(c[3]) for c in cases])))
    (work / "test/Census.t.sol").write_text(TEST.replace("CONTRACT", contract))
    p = subprocess.run([FORGE, "test", "--match-path", "test/Census.t.sol", "-vv"], cwd=work,
                       capture_output=True, text=True, timeout=3000)
    log = p.stdout + p.stderr
    (HERE / f"results/census_zknox_mldsa{tag}.log").write_text(log)
    rows = [dict(target=f"ZKNOX ETHDILITHIUM 742604e {contract}", vector=i, outcome=o)
            for i, o in re.findall(r"RESULT (\S+) (\S+)", log)]
    with open(HERE / f"results/census_zknox_mldsa{tag}.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r["vector"], r["outcome"])
    if not rows:
        print(log[-3000:])


if __name__ == "__main__":
    run("ML-DSA-65", 55, 6)
