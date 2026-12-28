"""Mutants of the SKALE LMS verifier (src/LMS.sol at a83e0d6) and the detectors that kill them.

Each mutant is one source edit to a copy of lms_base. Detectors:
  vectors  the RFC 8554 and hsslms test vectors (valid signatures only)
  suite    the repository's own 13 tests, with its differential fuzzing against a transcription of the RFC
  witness  a forgery built here without any secret key: the RFC transcription rejects it, the mutant accepts it
The formal proofs (Halmos) are not run: Halmos is not installed here.
Usage: python lms_mutants.py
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

HERE = ROOT
BASE = HERE / "lms_base"
WORK = TOOLS / "build/mutants"
sys.path.insert(0, str(BASE / "py"))
import lms_ref as L  # noqa: E402

VERIFY = "return climb(I, lay.q, lay.h, lay.m, Kc, path, _alloc(22 + 64 + 32)) == T1;"
MUTANTS = [
    ("none", "control, no change", None, None),
    ("msg_unbound", "the message is left out of Q", "uint256 len = 22 + n + msgLen;", "uint256 len = 22 + n;"),
    ("msg_32", "only the first 32 bytes of the message are hashed",
     "uint256 len = 22 + n + msgLen;", "uint256 len = 22 + n + (msgLen > 32 ? 32 : msgLen);"),
    ("root_16bit", "the root is compared on its first 16 bits", VERIFY,
     "return bytes2(climb(I, lay.q, lay.h, lay.m, Kc, path, _alloc(22 + 64 + 32))) == bytes2(T1);"),
    ("hss_unbound", "an HSS level's signature on the next public key is not checked",
     "            if (!_verifyLMS(keyPtr, keyLen, pubPtr, pubLen, sigPtr, sigLen)) return false;\n", ""),
    ("q_range", "the leaf index q is not checked against 2^h",
     "if (lay.q >= (1 << lay.h) || sigLen", "if (sigLen"),
    ("ots_type", "the signature's LM-OTS type is not compared with the key's",
     "        if (_u32(sigPtr + 4) != otstype) return (false, lay);\n", ""),
    ("lms_type", "the signature's LMS type is not compared with the key's",
     "        if (_u32(sigPtr + 8 + otsLen) != pubtype) return (false, lay);\n", ""),
    ("n_eq_m", "OTS and tree hash widths may differ", "        if (lay.n != lay.m) return (false, lay);\n", ""),
    ("levels", "the HSS level count is not matched with the signature",
     "        if (nspk + 1 != levels) return false;\n", ""),
]

# Phase 2: same defects, no mechanical tells (dead variables and promising comments removed).
MUTANTS_P2 = [
    ("none", "control, no change", None, None),
    ("hss_unbound", "an HSS level's signature on the next public key is not checked", [
        ("            uint256 sigPtr = _ptr(signature) + off;\n", ""),
        ("            // Each level signs the encoding of the next level's public key.\n"
         "            if (!_verifyLMS(keyPtr, keyLen, pubPtr, pubLen, sigPtr, sigLen)) return false;\n", ""),
    ], None),
    ("root_16bit", "the root is compared on its first 16 bits", [
        (VERIFY, "return bytes2(climb(I, lay.q, lay.h, lay.m, Kc, path, _alloc(22 + 64 + 32))) == bytes2(T1);"),
    ], None),
]

# Phase 3: no check is deleted; one operator is off by one.
MUTANTS_P3 = [
    ("none", "control, no change", None, None),
    ("levels_gt", "the HSS level count may be lower than the key's (!= became >)", [
        ("        if (nspk + 1 != levels) return false;", "        if (nspk + 1 > levels) return false;"),
    ], None),
    ("siglen_ge", "an LMS signature may be longer than its layout (!= became <)", [
        ("sigLen != 12 + otsLen + lay.m * lay.h", "sigLen < 12 + otsLen + lay.m * lay.h"),
    ], None),
]

VECTOR_TESTS = "test_rfc8554TestCasesVerify|test_everyLmsVectorVerifies|test_everyHssVectorVerifies"

WITNESS_TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {Test} from "forge-std/Test.sol";
import {LMS} from "../src/LMS.sol";
import {RFC8554} from "./proof/RFC8554.sol";
contract WitnessHarness {
    function lms(bytes calldata p, bytes calldata m, bytes calldata s) external view returns (bool) { return LMS.verifyLMS(p, m, s); }
    function hss(bytes calldata p, bytes calldata m, bytes calldata s) external view returns (bool) { return LMS.verifyHSS(p, m, s); }
}
contract WitnessTest is Test {
    function test_witness() public {
        string memory j = vm.readFile("test/vectors/witness.json");
        bytes memory p = vm.parseJsonBytes(j, ".pub");
        bytes memory m = vm.parseJsonBytes(j, ".msg");
        bytes memory s = vm.parseJsonBytes(j, ".sig");
        bool hss = vm.parseJsonBool(j, ".hss");
        WitnessHarness h = new WitnessHarness();
        assertFalse(hss ? RFC8554.hssVerify(m, s, p) : RFC8554.lmsVerify(m, s, p), "spec accepts the witness");
        assertTrue(hss ? h.hss(p, m, s) : h.lms(p, m, s), "verifier rejects the witness");
    }
}
"""


def vectors():
    d = json.load(open(BASE / "test/vectors/lms.json"))
    b = lambda xs: [bytes.fromhex(x[2:]) for x in xs]
    return b(d["lms_pub"]), b(d["lms_msg"]), b(d["lms_sig"]), b(d["hss_pub"]), b(d["hss_msg"]), b(d["hss_sig"])


def honest(rng, lmstype=5, otstype=4, msg=b"\x11" * 32):
    q = rng.randrange(32)
    pub, sig = L.synthetic_lms(lmstype, otstype, q, msg, rng)
    return pub, sig


def witness(mid, rng):
    """A forgery against a key whose owner never signed the forged message. None if none is known."""
    lp, lm, ls, hp, hm, hs = vectors()
    evil = b"pay the attacker".ljust(32, b"\0")
    if mid == "msg_unbound":
        return dict(pub=lp[0], msg=evil, sig=ls[0], hss=False)
    if mid == "msg_32":
        msg = b"\x22" * 32 + b"amount=1"
        pub, sig = honest(rng, msg=msg)
        return dict(pub=pub, msg=b"\x22" * 32 + b"amount=9", sig=sig, hss=False)
    if mid == "root_16bit":
        pub = lp[24]                                  # M32 H10 W4, a real RFC-style key
        m, h = L.LMS[L.strTou32(pub[:4])]
        ots, I, T1 = L.strTou32(pub[4:8]), pub[8:24], pub[24:24 + m]
        n, w, p, _ = L.LMOTS[ots]
        q = 3
        ots_sig = L.u32str(ots) + rng.randbytes(n * (p + 1))
        Kc = L.lmots_candidate(evil, ots_sig, ots, I, q)
        path = [rng.randbytes(m) for _ in range(h)]
        node = (1 << h) + q
        tmp = L.H(m, I + L.u32str(node) + L.u16str(0x8282) + Kc)
        for i in range(h - 1):
            sib = path[i]
            tmp = L.H(m, I + L.u32str(node >> 1) + L.u16str(0x8383) + (sib + tmp if node & 1 else tmp + sib))
            node >>= 1
        for k in range(1 << 22):
            sib = k.to_bytes(m, "big")
            root = L.H(m, I + L.u32str(1) + L.u16str(0x8383) + (sib + tmp if node & 1 else tmp + sib))
            if root[:2] == T1[:2]:
                path[-1] = sib
                break
        sig = L.u32str(q) + ots_sig + pub[:4] + b"".join(path)
        return dict(pub=pub, msg=evil, sig=sig, hss=False)
    if mid == "hss_unbound":
        pub, sig = hp[0], hs[0]
        sl = L.lms_sig_len(sig, 4)
        child_pub, child_sig = honest(rng, msg=evil)   # the attacker's own key and signature
        return dict(pub=pub, msg=evil, sig=sig[:4 + sl] + child_pub + child_sig, hss=True)
    if mid == "levels_gt":
        k = next(i for i, x in enumerate(hp) if L.strTou32(x[:4]) == 2)
        pub, sig = hp[k], hs[k]
        sl = L.lms_sig_len(sig, 4)
        m, _ = L.LMS[L.strTou32(sig[4 + sl:8 + sl])]
        child = sig[4 + sl:4 + sl + 24 + m]            # the next level's public key, signed by the top key
        return dict(pub=pub, msg=child, sig=L.u32str(0) + sig[4:4 + sl], hss=True)
    if mid == "siglen_ge":
        return dict(pub=lp[0], msg=lm[0], sig=ls[0] + b"\0", hss=False)
    return None


def run(cmd, cwd, timeout=300):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "TIMEOUT"
    return r.returncode == 0, r.stdout + r.stderr


def evaluate(mutant):
    mid, desc, old, new = mutant
    d = WORK / mid
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(BASE, d, ignore=shutil.ignore_patterns("out", "cache", "__pycache__"), dirs_exist_ok=True)
    src = d / "src/LMS.sol"
    if old is not None:
        s = src.read_text(encoding="utf-8")
        for o, n in (old if isinstance(old, list) else [(old, new)]):
            assert s.count(o) == 1, (mid, o[:40])
            s = s.replace(o, n)
        src.write_text(s, encoding="utf-8")
    (d / "test/Witness.t.sol").write_text(WITNESS_TEST)
    ok, log = run([FORGE, "build", "--skip", "test/proof/LMSEquivalence.t.sol"], d)
    if not ok:
        return dict(id=mid, change=desc, compiles=False)
    vec, _ = run([FORGE, "test", "--match-path", "test/LMS.t.sol", "--match-test", VECTOR_TESTS], d)
    suite, log = run([FORGE, "test", "--match-path", "test/LMS.t.sol"], d)
    failed = ["timeout"] if log == "TIMEOUT" else sorted(set(re.findall(r"(?m)^\[FAIL.*\] (\w+)\(", log)))
    row = dict(id=mid, change=desc, compiles=True, vectors_kill=not vec, suite_kill=not suite,
               suite_failing=" ".join(failed))
    return row


def main():
    import os
    ph = next((a for a in sys.argv if a in ("p2", "p3")), "")
    muts = {"p2": MUTANTS_P2, "p3": MUTANTS_P3}.get(ph, MUTANTS)
    csv_name = f"lms_{ph}.csv" if ph else "lms.csv"
    rng = random.Random(8554)
    witnesses = {m[0]: witness(m[0], rng) for m in muts}
    with ThreadPoolExecutor(3) as ex:
        rows = list(ex.map(evaluate, muts))
    for row in rows:
        mid = row["id"]
        row["witness"] = ""
        tried = [mid] if witnesses.get(mid) else []
        if mid == "none":
            tried = [k for k, v in witnesses.items() if v]
        for wid in tried:
            w = witnesses[wid]
            (WORK / mid / "test/vectors/witness.json").write_text(json.dumps(
                {k: ("0x" + v.hex() if isinstance(v, bytes) else v) for k, v in w.items()}))
            ok, log = run([FORGE, "test", "--match-path", "test/Witness.t.sol"], WORK / mid)
            if mid == "none":
                row["witness"] += f"{wid}:{'ACCEPTED' if ok else 'rejected'} "
            else:
                row["witness"] = "forgery accepted" if ok else "witness failed: " + \
                    (re.findall(r"(spec accepts|verifier rejects)[^\"]*", log) or ["?"])[0]
        print(row)
    keys = ["id", "change", "compiles", "vectors_kill", "suite_kill", "suite_failing", "witness"]
    with open(HERE / "results" / csv_name, "w", newline="") as f:
        wr = csv.DictWriter(f, keys)
        wr.writeheader()
        wr.writerows(rows)


if __name__ == "__main__":
    main()
