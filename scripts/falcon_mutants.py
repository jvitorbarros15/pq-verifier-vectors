"""Mutants of ZKNOX's eight-lane Falcon-512 verifier (falcon8 at 78e591f) and the detectors that kill them.

Detectors:
  vectors  the 100 NIST round-3 KAT signatures verify (accept-only, as a conformance check)
  suite    the repository's own falcon8 tests (exact norms, tampered KATs, reference cores, fuzzing)
  witness  a forgery under an honest key, built here without the secret key: its true squared
           norm is far above the bound, the mutant accepts it
Usage: python falcon_mutants.py
"""
from config import FORGE, ROOT, TOOLS
import csv
import hashlib
import json
import random
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

HERE = ROOT
BASE = HERE / "falcon_base"
WORK = TOOLS / "build/mutants_falcon"
import falcon_signer as FS  # noqa: E402
from falcon_signer import PARAMS, Q, FalconSigner, _matrix, _words, hash_to_point  # noqa: E402

CORE = "src/ZKNOX_falcon_core8.sol"
DECIDE = "return falcon_norm8(salt, msgHash, helper, s2, ntth) <= sigBound;"
MUTANTS = [
    ("none", "control, no change", None, None),
    ("norm_wrap32", "the squared norm is compared as a 32-bit value", DECIDE,
     "return uint32(falcon_norm8(salt, msgHash, helper, s2, ntth)) <= sigBound;"),
    ("s2_norm_dropped", "the ||s2||^2 half of the norm is left out",
     "norm = n2 + hashToPointNormS1c(", "norm = hashToPointNormS1c("),
    ("s2_range", "s2 fields >= q are not refused", "    if (outOfRange != 0) return type(uint256).max;\n", ""),
    ("key_range", "key fields >= q are not refused", "    if (badKey != 0) return type(uint256).max;\n", ""),
    ("bound_1024", "the Falcon-1024 bound is used", DECIDE,
     "return falcon_norm8(salt, msgHash, helper, s2, ntth) <= 70265242;"),
    ("bound_strict", "the bound is strict", DECIDE, "return falcon_norm8(salt, msgHash, helper, s2, ntth) < sigBound;"),
]


# Phase 2: no mechanical tells. n2 is kept only as the range flag; the comment matches the weakened code.
OLD_COMMENT = """/// @notice falcon_core on the eight-lane chain: accepts iff s2 and the key (in its
///         subring form, see falconProduct8) are in range, and
///         ||s2||^2 + ||h - s1||^2 <= sigBound with s1 = INTT(NTT(s2) o NTT(h))
///         and h = hashToPointNIST(salt, msgHash)."""
MUTANTS_P2 = [
    ("none", "control, no change", None, None),
    ("norm_wrap32", "the squared norm is compared as a 32-bit value", [
        (DECIDE, "return uint32(falcon_norm8(salt, msgHash, helper, s2, ntth)) <= sigBound;"),
    ], None),
    ("s2_norm_dropped", "the ||s2||^2 half of the norm is left out", [
        ("    (uint256 outOfRange, uint256 n2) = _s2NormCompact(s2);",
         "    (uint256 outOfRange,) = _s2NormCompact(s2);"),
        ("    norm = n2 + hashToPointNormS1c(salt, msgHash, helper, s1, 512);",
         "    norm = hashToPointNormS1c(salt, msgHash, helper, s1, 512);"),
        (OLD_COMMENT, OLD_COMMENT.replace("||s2||^2 + ||h - s1||^2", "||h - s1||^2")),
    ], None),
]

# Phase 3: no check is deleted. A padding byte is written instead of merged, and two sampler
# thresholds are off by one (the second is equivalent: the reduction that follows absorbs it).
MUTANTS_P3 = [
    ("none", "control, no change", None, None),
    ("pad_overwrite", "the last SHAKE padding byte is written, not merged with 0x1f", [
        ("mstore8(last, or(byte(0, mload(last)), 0x80))", "mstore8(last, 0x80)"),
    ], None),
    ("reject_5q", "hash-to-point keeps a candidate equal to 5q (threshold off by one)", [
        ("uint256 constant _S_0FFB = 0x" + "0ffb" * 16, "uint256 constant _S_0FFB = 0x" + "0ffa" * 16),
    ], None),
    ("k3q_equiv", "the 3q fold starts at 3q + 1 (equivalent mutant, trap for reviewers)", [
        ("uint256 constant _S_K3Q = 0x" + "6ffd" * 16, "uint256 constant _S_K3Q = 0x" + "6ffc" * 16),
    ], None),
]

# Not one of the 30: an edit to the entry point, added for the salt case ZKNOX reported (CVETH-2025-080201).
ENTRY = "src/ZKNOX_falcon8.sol"
MUTANTS_ENTRY = [
    ("none", "control, no change", None, None),
    ("salt_shift", "the entry point does not check the salt length",
     '        if (salt.length != 40) revert("invalid salt length");\n', ""),
]

TESTS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {Test} from "forge-std/Test.sol";
import "../src/ZKNOX_falcon8.sol";
contract Detect is Test {
    ZKNOX_falcon8 f;
    string json;
    function setUp() public {
        string[] memory c = new string[](2);
        c[0] = "cat";
        c[1] = "test/f1600_zknox.hex";
        bytes memory rt = vm.ffi(c);
        bytes memory init = abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt);
        address helper;
        assembly { helper := create(0, add(init, 32), mload(init)) }
        f = new ZKNOX_falcon8(helper);
        json = vm.readFile("test/falcon512_vectors.json");
    }
    function _ok(string memory j, string memory p) internal view returns (bool) {
        return f.verify(vm.parseJsonBytes(j, string.concat(p, ".msg")), vm.parseJsonBytes(j, string.concat(p, ".salt")),
            vm.parseJsonUintArray(j, string.concat(p, ".s2")), vm.parseJsonUintArray(j, string.concat(p, ".ntth")));
    }
    function test_vectors() public view {
        for (uint256 k; k < 100; k++) assertTrue(_ok(json, string.concat(".kat[", vm.toString(k), "]")));
    }
    function test_witness() public view {
        assertTrue(_ok(vm.readFile("test/witness.json"), ""), "verifier rejects the witness");
    }
}
"""


def ring(n):
    ev, inv = _matrix(n)
    mul = lambda a, b: (inv @ ((ev @ (np.array(a) % Q) % Q) * (ev @ (np.array(b) % Q) % Q) % Q) % Q)
    return ev, inv, mul


def centered(v):
    v = np.array(v) % Q
    return np.where(v > Q // 2, v - Q, v)


def norm(s2, h, point, mul):
    t = centered(np.array(point) - mul(s2, h))
    return int((centered(s2) ** 2).sum() + (t ** 2).sum())


def stream(salt, msg, n=512):
    raw = hashlib.shake_256(salt + msg).digest(8 * n)
    return [raw[i] << 8 | raw[i + 1] for i in range(0, len(raw), 2)]


def h2p_keep_5q(n, salt, msg):
    return [x % Q for x in stream(salt, msg, n) if x <= 5 * Q][:n]


def hits_5q(salt, msg, n=512):
    """True if a candidate equal to 5q is read before n candidates are accepted."""
    got = 0
    for x in stream(salt, msg, n):
        if x == 5 * Q:
            return True
        got += x < 5 * Q
        if got == n:
            return False


def witness(mid, signer, rng):
    n, bound = 512, PARAMS[512][2]
    words = lambda b: [int.from_bytes(b[i:i + 32], "big") for i in range(0, len(b), 32)]
    if mid == "pad_overwrite":
        # salt || signed is 134 bytes: its 0x1f pad byte is the forged message's last byte
        signed = b"pay the owner".ljust(94, b"\0")
        sig = signer.sign(signed)
        return dict(msg="0x" + (signed + b"\x1f").hex(), salt="0x" + sig[:40].hex(), s2=words(sig[40:]),
                    ntth=words(signer.key), true_norm="one honest signature on another message, no key")
    if mid == "salt_shift":
        # one salt byte moves into the message; salt || message, and so the hash point, is unchanged
        signed = b"pay the owner".ljust(32, b"\0")
        sig = signer.sign(signed)
        return dict(msg="0x" + (sig[39:40] + signed).hex(), salt="0x" + sig[:39].hex(), s2=words(sig[40:]),
                    ntth=words(signer.key), true_norm="one honest signature on another message, no key")
    if mid == "reject_5q":
        msg = b"pay the attacker".ljust(32, b"\0")
        salt = next(s for s in (rng.randbytes(40) for _ in range(20000)) if hits_5q(s, msg))
        FS.hash_to_point = h2p_keep_5q                 # sign against the mutant's hash point
        try:
            sig = signer.sign(msg, salt)
        finally:
            FS.hash_to_point = hash_to_point
        return dict(msg="0x" + msg.hex(), salt="0x" + salt.hex(), s2=words(sig[40:]), ntth=words(signer.key),
                    true_norm="needs the signing key: divergence, not a keyless forgery")
    ev, inv, mul = ring(n)
    h = signer.h
    msg = b"pay the attacker".ljust(32, b"\0")
    salt = rng.randbytes(40)
    point = hash_to_point(n, salt, msg)
    hinv = (inv @ np.array([pow(int(x), -1, Q) for x in ev @ (np.array(h) % Q) % Q]) % Q)
    if mid == "s2_norm_dropped":
        s2 = mul(point, hinv)                          # s2 h = point: the other half of the norm is 0
    elif mid == "norm_wrap32":
        target = 2 << 32
        for _ in range(10000):
            s2 = np.array([rng.randint(-3550, 3550) for _ in range(n)]) % Q
            if 0 <= norm(s2, h, point, mul) - target <= bound:
                break
        else:
            return None
    else:
        return None
    s2 = [int(x) for x in np.array(s2) % Q]
    true = norm(s2, h, point, mul)
    assert true > bound
    words = lambda b: [int.from_bytes(b[i:i + 32], "big") for i in range(0, len(b), 32)]
    return dict(msg="0x" + msg.hex(), salt="0x" + salt.hex(), s2=words(_words(s2)), ntth=words(signer.key),
                true_norm=true)


def run(cmd, cwd, timeout=600):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "TIMEOUT"
    return r.returncode == 0, r.stdout + r.stderr


def evaluate(mutant):
    mid, desc, old, new = mutant
    d = WORK / mid
    shutil.copytree(BASE, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("out", "cache"))
    file = ENTRY if mid == "salt_shift" else CORE
    src = d / file
    s = (BASE / file).read_text()
    if old is not None:
        for o, n in (old if isinstance(old, list) else [(old, new)]):
            assert s.count(o) == 1, (mid, o[:40])
            s = s.replace(o, n)
    src.write_text(s)
    (d / "test/Detect.t.sol").write_text(TESTS)
    ok, log = run([FORGE, "build"], d)
    if not ok:
        return dict(id=mid, change=desc, compiles=False)
    vec, _ = run([FORGE, "test", "--match-test", "test_vectors"], d)
    suite, log = run([FORGE, "test", "--match-path", "test/falcon8.t.sol"], d)
    failed = ["timeout"] if log == "TIMEOUT" else sorted(set(re.findall(r"(?m)^\[FAIL.*\] (\w+)\(", log)))
    return dict(id=mid, change=desc, compiles=True, vectors_kill=not vec, suite_kill=not suite,
                suite_failing=" ".join(failed))


def main():
    ph = next((a for a in sys.argv if a in ("p2", "p3", "entry")), "")
    muts = {"p2": MUTANTS_P2, "p3": MUTANTS_P3, "entry": MUTANTS_ENTRY}.get(ph, MUTANTS)
    csv_name = f"falcon_{ph}.csv" if ph else "falcon.csv"
    rng = random.Random(512)
    signer = FalconSigner(512, bytes(32))
    witnesses = {m[0]: witness(m[0], signer, rng) for m in muts}
    with ThreadPoolExecutor(2) as ex:
        rows = list(ex.map(evaluate, muts))
    for row in rows:
        mid = row["id"]
        row["witness"] = ""
        tried = [k for k, v in witnesses.items() if v] if mid == "none" else ([mid] if witnesses.get(mid) else [])
        for wid in tried:
            (WORK / mid / "test/witness.json").write_text(json.dumps(witnesses[wid]))
            ok, _ = run([FORGE, "test", "--match-test", "test_witness"], WORK / mid)
            if mid == "none":
                row["witness"] += f"{wid}:{'ACCEPTED' if ok else 'rejected'} "
            else:
                row["witness"] = f"accepted ({witnesses[wid]['true_norm']})" if ok else "witness rejected"
        print(row, flush=True)
    keys = ["id", "change", "compiles", "vectors_kill", "suite_kill", "suite_failing", "witness"]
    with open(HERE / "results" / csv_name, "w", newline="") as f:
        wr = csv.DictWriter(f, keys)
        wr.writeheader()
        wr.writerows(rows)


if __name__ == "__main__":
    main()
