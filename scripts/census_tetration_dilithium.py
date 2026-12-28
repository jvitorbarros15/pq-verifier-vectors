"""Probes Tetration-Lab/dilithium-solidity at 8ec4419 with the ML-DSA negative transformations.

That verifier is Dilithium2 with Keccak-256 in place of SHAKE and a 32-byte challenge, so the suite's FIPS 204
signatures do not apply. The same transformations are applied to the honest signature in the repository's own test.
The work copy relaxes `pragma solidity 0.8.25` to `^0.8.25` (compiled with 0.8.30); nothing else is changed.
Usage: python census_tetration_dilithium.py
"""
from config import FORGE, ROOT, TOOLS
import csv
import json
import re
import subprocess
from pathlib import Path

HERE = ROOT
WORK = TOOLS / "build/census/tetration_dilithium"
OMEGA, K = 80, 4


def main():
    src = (WORK / "test/Dillithium.t.sol").read_text()
    pk, sig, msg = (bytes.fromhex(h) for h in re.findall(r'hex"([0-9a-f]+)"', src[src.index("function test_verify()"):])[:3])
    assert (len(pk), len(sig)) == (1312, 2420)
    hint = sig[-(OMEGA + K):]
    ends = list(hint[OMEGA:])
    row = next(i for i in range(K) if ends[i] - (ends[i - 1] if i else 0) >= 2)
    a = ends[row - 1] if row else 0

    def with_hint(h):
        return sig[:-(OMEGA + K)] + bytes(h)

    swap = bytearray(hint); swap[a], swap[a + 1] = swap[a + 1], swap[a]
    dup = bytearray(hint); dup[a + 1] = dup[a]
    assert ends[-1] < OMEGA, "no unused hint tail in this signature"
    tail = bytearray(hint); tail[OMEGA - 1] = 1
    cases = [("control_valid", msg, sig), ("control_wrong_msg", msg + b"!", sig),
             ("sig_len", msg, sig + b"\0"), ("hint_order", msg, with_hint(swap)),
             ("hint_dup", msg, with_hint(dup)), ("hint_tail", msg, with_hint(tail))]
    (WORK / "test/census.json").write_text(json.dumps(dict(
        pk="0x" + pk.hex(), ids=[c[0] for c in cases], msgs=["0x" + c[1].hex() for c in cases],
        sigs=["0x" + c[2].hex() for c in cases])))
    p = subprocess.run([FORGE, "test", "--match-path", "test/Census.t.sol", "-vv"], cwd=WORK,
                       capture_output=True, text=True, timeout=3000)
    log = p.stdout + p.stderr
    (HERE / "results/census_tetration_dilithium.log").write_text(log)
    rows = [dict(target="Tetration-Lab dilithium-solidity 8ec4419", vector=i, outcome=o)
            for i, o in re.findall(r"RESULT (\S+) (\S+)", log)]
    with open(HERE / "results/census_tetration_dilithium.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print(r["vector"], r["outcome"])
    if not rows:
        print(log[-3000:])


if __name__ == "__main__":
    main()
