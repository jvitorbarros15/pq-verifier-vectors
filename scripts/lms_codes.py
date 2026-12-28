"""LMS vectors for every parameter set a verifier takes: each pair of type codes in key and signature, laid out as either code asks.

The codes tried are the accepted ones, their neighbours, 0 and 2^32 - 1. The type codes are not hashed, so a verifier that loses a check on them accepts.
A tree code without an entry in the standard is laid out with height 5 (code - 4), the rule that verifiers use, when that gives 0 to 30.
Written after the registered test, in answer to the nine mutants of Atlas's verifier that the vectors miss.
Usage: python lms_codes.py     Runs them on Atlas's verifier and on its 24 mutants that count. Writes results/holdout_atlas_codes.csv"""
import csv
import random
from concurrent.futures import ThreadPoolExecutor

import auto_mutants as A
import census_new as N
import holdout as H

L, C, hx, u32 = N.L, N.C, N.hx, N.u32


def made(tree, ots, height, msg, rng):
    """A key and a signature that verify, for a tree of any height."""
    keep = L.LMS.get(tree)
    L.LMS[tree] = (32, height)
    try:
        return C.key(tree, ots, 0, msg, rng)
    finally:
        L.LMS.pop(tree)
        if keep:
            L.LMS[tree] = keep


def codes(trees, otss, msg=N.MSG):
    """(name, expected, key, signature) for a verifier that takes these tree and one-time types."""
    near = lambda good: sorted({0, 2 ** 32 - 1} | {c + d for c in good for d in (-1, 0, 1)})
    rng, out = random.Random(8554), []
    height = lambda c: 5 * (c - 4) if 4 <= c <= 10 else None
    for o in otss:
        at = 8 + 32 * (L.LMOTS[o][2] + 1)
        for a in near(trees):
            for b in near(trees):
                for h in {x for x in (height(a), height(b)) if x is not None} or {5}:
                    p, s = made(5, o, h, msg, rng)
                    p, s = u32(a) + p[4:], s[:at] + u32(b) + s[at + 4:]
                    ok = a == b and a in trees and h == height(a)
                    out.append((f"one-time type {o}; tree type {a} in the key, {b} in the signature, {h} path nodes", ok, p, s))
    for t in trees:
        for a in near(otss):
            for b in near(otss):
                for o in {x for x in (a, b) if x in L.LMOTS and L.LMOTS[x][0] == 32} or {otss[0]}:
                    p, s = C.key(t, o, 0, msg, rng)
                    p, s = p[:4] + u32(a) + p[8:], s[:4] + u32(b) + s[8:]
                    out.append((f"tree type {t}; one-time type {a} in the key, {b} in the signature, {L.LMOTS[o][2]} chains", a == b == o and a in otss, p, s))
    for n, ok, p, s in out:
        try:
            got = L.lms_verify(msg, s, p)
        except Exception:
            got = False
        # the reference takes every set of the standard; a verifier that takes fewer must refuse the others
        assert (got and L.strTou32(p[:4]) in trees and L.strTou32(p[4:8]) in otss) == ok, n
    return out


if __name__ == "__main__":
    vs = codes([5, 6, 7, 8, 9], [4])
    t = H.ready("atlas")
    print(len(vs), "vectors,", sum(ok for _, ok, _, _ in vs), "to accept", flush=True)
    judge = {r["id"]: r["majority"] for r in csv.DictReader(open(H.HERE / "results/holdout_judge.csv", encoding="utf-8")) if r["target"] == "atlas" and r["new"] == "True"}
    rows = {r["id"]: r for r in csv.DictReader(open(H.HERE / "results/holdout_atlas.csv", encoding="utf-8")) if r["status"] == "ran" and r["failed_valid"] == "0"}
    ids = [i for i, r in rows.items() if r["caught_by"] or judge.get(i) == "CAN"]
    pool = {f"atlas-{p[6]}": p for p in A.mutants(t)}
    t["test"] = t["test"][:t["test"].index("    function test_detect()")] + H.FUZZ
    run = H.workers("atlas", "codes", t, H.fuzz_doc("atlas", t, [dict(p=hx(p), m=hx(N.MSG), s=hx(s)) for _, _, p, s in vs]))
    st, base, _ = run(None)
    assert st == "ran" and len(base) == len(vs), st
    print("the original is wrong on", [n for b, (n, ok, _, _) in zip(base, vs) if (b == "1") != ok], flush=True)
    with open(H.HERE / "results/holdout_atlas_codes.csv", "w", newline="", encoding="utf-8") as f, ThreadPoolExecutor(A.WORKERS) as ex:
        w = csv.writer(f)
        w.writerow(["id", "rounds_1_to_3", "codes_that_differ", "first"])
        for i, (st, bits, _) in zip(ids, ex.map(run, [pool[i] for i in ids])):
            assert st == "ran" and len(bits) == len(vs), (i, st)
            hit = [n for a, b, (n, *_) in zip(bits, base, vs) if a != b]
            old = bool({x.split(":")[0] for x in rows[i]["caught_by"].split()} & {"r1", "r2", "r3"})
            w.writerow([i, "caught" if old else "", len(hit), hit[0] if hit else ""])
            f.flush()
            print(i, "caught" if old else "missed", len(hit), hit[:1], flush=True)
