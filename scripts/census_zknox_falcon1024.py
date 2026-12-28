"""Runs Falcon-1024 negative cases against ZKNOX_falcon1024 of ZKNOX ETHFALCON at 78e591f.

Two honest signatures (32-byte and 94-byte message) are the positive control. The negative cases need no secret key:
norm_wrap32 and s2_norm_dropped are the falcon_mutants constructions at n = 1024 (true squared norm far above the bound).
Usage: python census_zknox_falcon1024.py
"""
from config import ROOT, TOOLS
import csv
import json
import random
import re
import subprocess
from pathlib import Path

import numpy as np

import falcon_mutants as F
from falcon_signer import PARAMS, FalconSigner, _words, hash_to_point

HERE = ROOT
WORK = TOOLS / "build/census/zknox_falcon1024"
N = 1024

TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import "../src/ZKNOX_falcon1024.sol";

contract CensusTest is Test {
    function test_census() public {
        string[] memory c = new string[](2);
        c[0] = "cat";
        c[1] = "test/f1600_zknox.hex";
        bytes memory rt = vm.ffi(c);
        bytes memory init = abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt);
        address helper;
        assembly {
            helper := create(0, add(init, 32), mload(init))
        }
        ZKNOX_falcon1024 v = new ZKNOX_falcon1024(helper);
        string memory j = vm.readFile("test/census.json");
        uint256[] memory ntth = vm.parseJsonUintArray(j, ".ntth");
        string[] memory ids = vm.parseJsonStringArray(j, ".ids");
        bytes[] memory msgs = vm.parseJsonBytesArray(j, ".msgs");
        bytes[] memory salts = vm.parseJsonBytesArray(j, ".salts");
        for (uint256 i = 0; i < ids.length; i++) {
            uint256[] memory s2 = vm.parseJsonUintArray(j, string.concat(".s2[", vm.toString(i), "]"));
            string memory r;
            try v.verify(msgs[i], salts[i], s2, ntth) returns (bool ok) {
                r = ok ? "accepts" : "rejects";
            } catch {
                r = "reverts";
            }
            emit log_string(string.concat("RESULT ", ids[i], " ", r));
        }
    }
}
"""


def main():
    signer = FalconSigner(N, bytes(32))
    bound = PARAMS[N][2]
    words = lambda b: [int.from_bytes(b[i:i + 32], "big") for i in range(0, len(b), 32)]
    hx = lambda b: "0x" + b.hex()
    ev, inv, mul = F.ring(N)
    h = signer.h
    cases, notes = [], {}
    for name, msg in (("control_valid_32", b"pay the owner".ljust(32, b"\0")), ("control_valid_94", b"pay the owner".ljust(94, b"\0"))):
        sig = signer.sign(msg)
        s2 = [w >> (16 * i) & 0xFFFF for w in words(sig[40:]) for i in range(16)]
        notes[name] = F.norm(s2, h, hash_to_point(N, sig[:40], msg), mul)
        assert notes[name] <= bound
        cases.append((name, hx(msg), hx(sig[:40]), words(sig[40:])))
    _, msg, salt, s2 = cases[0]
    cases.append(("control_wrong_msg", hx(b"pay the attacker".ljust(32, b"\0")), salt, s2))

    rng = random.Random(N)
    msg = b"pay the attacker".ljust(32, b"\0")
    salt = rng.randbytes(40)
    point = hash_to_point(N, salt, msg)
    # 4 * 2^32: the expected norm of a uniform s2 in [-3550, 3550] plus a uniform other half at n = 1024
    target, wrap = 4 << 32, None
    for _ in range(10000):
        s2 = np.array([rng.randint(-3550, 3550) for _ in range(N)]) % F.Q
        if 0 <= F.norm(s2, h, point, mul) - target <= bound:
            wrap = s2
            break
    hinv = (inv @ np.array([pow(int(x), -1, F.Q) for x in ev @ (np.array(h) % F.Q) % F.Q]) % F.Q)
    dropped = mul(point, hinv)                           # s2 h = point: the other half of the norm is 0
    assert not F.centered(np.array(point) - mul(dropped, h)).any()
    for name, s2 in (("norm_wrap32", wrap), ("s2_norm_dropped", dropped)):
        if s2 is None:
            notes[name] = "not built: no s2 in 10000 draws"
            continue
        s2 = [int(x) for x in np.array(s2) % F.Q]
        notes[name] = F.norm(s2, h, point, mul)
        assert notes[name] > bound
        cases.append((name, hx(msg), hx(salt), words(_words(s2))))

    # probe: the 32-byte control with q added to the lowest 16-bit field of s2
    _, msg, salt, s2 = cases[0]
    assert s2[0] & 0xFFFF < 65536 - F.Q
    cases.append(("probe_s2_plus_q", msg, salt, [s2[0] + F.Q, *s2[1:]]))
    # harness probe: an all-zero s2 under the honest salt and message
    cases.append(("probe_zero_s2", msg, salt, [0] * (N // 16)))
    for k, v in notes.items():
        print("true squared norm", k, v, f"(bound {bound})")

    (WORK / "test/census.json").write_text(json.dumps(dict(
        ntth=words(signer.key), ids=[c[0] for c in cases], msgs=[c[1] for c in cases],
        salts=[c[2] for c in cases], s2=[c[3] for c in cases], true_norm=notes)))
    (WORK / "test/Census.t.sol").write_text(TEST)
    p = subprocess.run([F.FORGE, "test", "--match-path", "test/Census.t.sol", "-vv"], cwd=WORK,
                       capture_output=True, text=True, timeout=1800)
    log = p.stdout + p.stderr
    (HERE / "results/census_zknox_falcon1024.log").write_text(log)
    rows = [dict(target="ZKNOX ETHFALCON 78e591f ZKNOX_falcon1024", vector=i, outcome=o)
            for i, o in re.findall(r"RESULT (\S+) (\S+)", log)]
    rows += [dict(target="ZKNOX ETHFALCON 78e591f ZKNOX_falcon1024", vector=k, outcome=v)
             for k, v in notes.items() if isinstance(v, str)]
    with open(HERE / "results/census_zknox_falcon1024.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r["vector"], r["outcome"])
    if not rows:
        print(log[-3000:])


if __name__ == "__main__":
    main()
