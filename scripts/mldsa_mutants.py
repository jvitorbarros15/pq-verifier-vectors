"""Mutants of SKALE's ML-DSA verifier (src/MLDSA.sol at 088fee2) and the detectors that kill them.

Detectors:
  vectors  NIST ACVP sigVer for ML-DSA-44/65/87 (expected-pass and expected-fail cases)
  suite    the repository's own MLDSA tests (differential vectors, bit flips, malformed hints, z bounds, fuzzing)
  witness  an input the unmutated verifier rejects and the mutant accepts, built from OpenSSL
           signatures of other messages or contexts, with no secret key
Usage: python mldsa_mutants.py
"""
from config import FORGE, ROOT, TOOLS
import csv
import json
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = ROOT
BASE = HERE / "mldsa_base"
WORK = TOOLS / "build/mutants_mldsa"
KEYS = TOOLS / "build/mutants_mldsa_signer"
from mldsa65 import Signer  # noqa: E402

SRC = "src/MLDSA.sol"
HINT_ORDER = """                    if gt(index, first) {
                        if iszero(lt(byte(0, mload(add(y, sub(index, 1)))), cur)) {
                            ok := 0
                            break
                        }
                    }
"""
HINT_TAIL = """            if ok {
                for {} lt(index, omega) { index := add(index, 1) } {
                    if byte(0, mload(add(y, index))) {
                        ok := 0
                        break
                    }
                }
            }
"""
Z44 = """and(and(gt(r0, 78), lt(r0, 262066)), and(gt(r1, 78), lt(r1, 262066))),
                        and(and(gt(r2, 78), lt(r2, 262066)), and(gt(r3, 78), lt(r3, 262066)))"""
CT48 = """            if eq(cLen, 48) {
                let hi := not(sub(shl(128, 1), 1)) // top 16 bytes: c̃ is 48 = 32 + 16 bytes
                same := and(same, eq(and(c1, hi), and(mload(add(s, 0x20)), hi)))
            }
"""
CALL = "        return verifyInternal(set, publicKey, _formatMessage(ctx, message), signature);"
MUTANTS = [
    ("none", "control, no change", None, None),
    ("ctx_dropped", "the context is not hashed", CALL,
     "        return verifyInternal(set, publicKey, _formatMessage(\"\", message), signature);"),
    ("ctx_len", "a context over 255 bytes is not refused (its length byte wraps)",
     "        if (ctx.length > 255) return false;\n" + CALL, CALL),
    ("hint_order", "hint indices need not increase", HINT_ORDER, ""),
    ("hint_tail", "unused hint bytes need not be zero", HINT_TAIL, ""),
    ("sig_len", "a signature longer than the set's size is accepted",
     "        if (signature.length != p.sigBytes) return false;", "        if (signature.length < p.sigBytes) return false;"),
    ("z_bound_44", "ML-DSA-44 z is not checked against gamma1 - beta", Z44, "1, 1"),
    ("ctilde_65", "only 32 of ML-DSA-65's 48 c-tilde bytes are compared", CT48, ""),
]


# Phase 2: no mechanical tells. ctx check removed from BOTH paths and the natspec; the dead
# `first` line and the doc bullets for the removed hint checks are removed.
CTX_PRE = """        if (ctx.length > 255) return false;
        return verifyPrecomputedInternal(set, blob, _formatMessage(ctx, message), signature);"""
NATSPEC = """    /// @dev    A context longer than 255 bytes is an error in FIPS 204; here it is `false`.
"""
DOC_ORDER = """    ///         - indices within a row not STRICTLY increasing (a repeated index is
    ///           malformed even though it would decode to the same h — accepting it
    ///           would break strong unforgeability);
"""
DOC_TAIL = """    ///         - a non-zero byte in the unused tail y[Index..ω).
"""
MUTANTS_P2 = [
    ("none", "control, no change", None, None),
    ("ctx_len", "a context over 255 bytes is not refused (both paths, natspec adjusted)", [
        ("        if (ctx.length > 255) return false;\n" + CALL, CALL),
        (CTX_PRE, "        return verifyPrecomputedInternal(set, blob, _formatMessage(ctx, message), signature);"),
        (NATSPEC, ""),
    ], None),
    ("hint_order", "hint indices need not increase (dead `first` and doc bullet removed)", [
        (HINT_ORDER, ""),
        ("                let first := index\n", ""),
        (DOC_ORDER, ""),
    ], None),
    ("hint_tail", "unused hint bytes need not be zero (doc bullet removed)", [
        (HINT_TAIL, ""),
        (DOC_TAIL, ""),
    ], None),
    ("sig_len", "a signature longer than the set's size is accepted", [
        ("        if (signature.length != p.sigBytes) return false;",
         "        if (signature.length < p.sigBytes) return false;"),
    ], None),
]

# Phase 3: no check is deleted; one operator or constant is off by one.
PREV = "if iszero(lt(byte(0, mload(add(y, sub(index, 1)))), cur)) {"
MUTANTS_P3 = [
    ("none", "control, no change", None, None),
    ("ctx_256", "a 256-byte context is accepted (> 255 became > 256, both paths)", [
        ("        if (ctx.length > 255) return false;\n" + CALL, "        if (ctx.length > 256) return false;\n" + CALL),
        (CTX_PRE, CTX_PRE.replace("> 255", "> 256")),
    ], None),
    ("hint_dup", "a hint index may repeat (strictly increasing became non-decreasing)", [
        (PREV, "if gt(byte(0, mload(add(y, sub(index, 1)))), cur) {"),
    ], None),
    ("z_edge", "ML-DSA-44: one z lane in four accepts r = 2*gamma1 - beta (262066 became 262067)", [
        (Z44, Z44.replace("lt(r3, 262066)", "lt(r3, 262067)")),
    ], None),
]

TESTS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {Test} from "forge-std/Test.sol";
import {ParamSet, ML_DSA_44} from "../src/IMLDSAVerifier.sol";
import {MLDSA} from "../src/MLDSA.sol";
contract H {
    function v(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig) external view returns (bool) {
        return MLDSA.verifyWithContext(ML_DSA_44, pk, ctx, m, sig);
    }
}
contract Witness is Test {
    function test_witness() public {
        string memory j = vm.readFile("test/mldsa/witness.json");
        H h = new H();
        assertTrue(h.v(vm.parseJsonBytes(j, ".pk"), vm.parseJsonBytes(j, ".ctx"), vm.parseJsonBytes(j, ".msg"),
            vm.parseJsonBytes(j, ".sig")), "verifier rejects the witness");
    }
}
"""
Y, OMEGA, K = 32 + 4 * 576, 80, 4


def hints_of(sig):
    y = sig[Y:]
    rows, start = [], 0
    for i in range(K):
        rows.append(list(y[start:y[OMEGA + i]]))
        start = y[OMEGA + i]
    return rows


def witnesses():
    KEYS.mkdir(parents=True, exist_ok=True)
    s = Signer(bytes(range(32)), KEYS, "ML-DSA-44")
    evil = b"pay the attacker".ljust(32, b"\0")
    w = {}
    sig = s.sign(evil)
    w["ctx_dropped"] = dict(ctx=b"bridge-B", msg=evil, sig=sig)
    X = b"A" * 256
    w["ctx_len"] = dict(ctx=X, msg=evil, sig=s.sign(X + evil))
    w["ctx_256"] = w["ctx_len"]
    w["sig_len"] = dict(ctx=b"", msg=evil, sig=sig + b"\0")
    for n in range(200):
        m = n.to_bytes(32, "big")
        sg = bytearray(s.sign(m))
        rows = hints_of(sg)
        r = next((i for i, h in enumerate(rows) if len(h) >= 2), None)
        if r is not None and "hint_order" not in w:
            at = Y + sum(len(h) for h in rows[:r])
            bad = bytearray(sg)
            bad[at], bad[at + 1] = sg[at + 1], sg[at]
            w["hint_order"] = dict(ctx=b"", msg=m, sig=bytes(bad))
        used = sum(len(h) for h in rows)
        if used < OMEGA and "hint_tail" not in w:
            bad = bytearray(sg)
            bad[Y + OMEGA - 1] = 1
            w["hint_tail"] = dict(ctx=b"", msg=m, sig=bytes(bad))
        if r is not None and used < OMEGA and "hint_dup" not in w:
            at = Y + sum(len(h) for h in rows[:r])
            bad = bytearray(sg)
            bad[at + 1:Y + OMEGA] = sg[at:Y + OMEGA - 1]      # repeat the row's first index, drop one zero tail byte
            for i in range(r, K):
                bad[Y + OMEGA + i] += 1
            w["hint_dup"] = dict(ctx=b"", msg=m, sig=bytes(bad))
        if len(w) == 7:
            break
    for v in w.values():
        v["pk"] = s.pk
    return w


def run(cmd, cwd, timeout=900):
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "TIMEOUT"
    return r.returncode == 0, r.stdout + r.stderr


def evaluate(mutant):
    mid, desc, old, new = mutant
    d = WORK / mid
    shutil.copytree(BASE, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("out", "cache", "desktop.ini"))
    if not (d / "lib").exists():
        shutil.copytree(str(TOOLS / "src/skale/lib"), d / "lib")
    s = (BASE / SRC).read_text(encoding="utf-8")
    if old is not None:
        for o, n in (old if isinstance(old, list) else [(old, new)]):
            assert s.count(o) == 1, (mid, o[:40])
            s = s.replace(o, n)
    (d / SRC).write_text(s, encoding="utf-8")
    (d / "test/Witness.t.sol").write_text(TESTS)
    ok, log = run([FORGE, "build"], d)
    if not ok:
        return dict(id=mid, change=desc, compiles=False, suite_failing=log[-300:])
    vec, _ = run([FORGE, "test", "--match-path", "test/MLDSA.t.sol", "--match-test", "test_acvp"], d)
    suite, log = run([FORGE, "test", "--match-path", "test/MLDSA.t.sol"], d)
    failed = ["timeout"] if log == "TIMEOUT" else sorted(set(re.findall(r"(?m)^\[FAIL.*\] (\w+)\(", log)))
    return dict(id=mid, change=desc, compiles=True, vectors_kill=not vec, suite_kill=not suite,
                suite_failing=" ".join(failed))


def main():
    ph = next((a for a in sys.argv if a in ("p2", "p3")), "")
    muts = {"p2": MUTANTS_P2, "p3": MUTANTS_P3}.get(ph, MUTANTS)
    csv_name = f"mldsa_{ph}.csv" if ph else "mldsa.csv"
    ws = witnesses()
    with ThreadPoolExecutor(4) as ex:
        rows = list(ex.map(evaluate, muts))
    for row in rows:
        mid = row["id"]
        row["witness"] = ""
        if not row.get("compiles"):
            print(row, flush=True)
            continue
        tried = list(ws) if mid == "none" else ([mid] if mid in ws else [])
        for wid in tried:
            (WORK / mid / "test/mldsa/witness.json").write_text(json.dumps({k: "0x" + v.hex() for k, v in ws[wid].items()}))
            ok, _ = run([FORGE, "test", "--match-path", "test/Witness.t.sol"], WORK / mid)
            if mid == "none":
                row["witness"] += f"{wid}:{'ACCEPTED' if ok else 'rejected'} "
            else:
                row["witness"] = "accepted" if ok else "witness rejected"
        print(row, flush=True)
    keys = ["id", "change", "compiles", "vectors_kill", "suite_kill", "suite_failing", "witness"]
    with open(HERE / "results" / csv_name, "w", newline="") as f:
        wr = csv.DictWriter(f, keys, extrasaction="ignore")
        wr.writeheader()
        wr.writerows(rows)


if __name__ == "__main__":
    main()
