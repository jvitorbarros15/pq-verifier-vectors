"""An input for each of the nine mutants of the registered test that no detector shows, so that they no longer rest on the judges.
Each input was written after reading the mutant, so it proves that the answer can change and says nothing about what the vectors catch.
Usage: python holdout_witness.py     Writes results/holdout_witness.csv"""
import csv
import json
import random
from concurrent.futures import ThreadPoolExecutor

import numpy as np

import auto_mutants as A
import census_new as N
import holdout as H

hx, K, Q = H.hx, H.K, H.Q


def lms(kind, height):
    """An honest-looking key and signature for a tree type that Atlas's verifier must refuse, built forward from a random path."""
    keep = N.L.LMS.get(kind)
    N.L.LMS[kind] = (32, height)
    try:
        p, s = N.C.key(kind, 4, 0, N.MSG, random.Random(kind))
        assert N.L.lms_verify(N.MSG, s, p)
    finally:
        N.L.LMS.pop(kind)
        if keep:
            N.L.LMS[kind] = keep
    return dict(p=hx(p), m=hx(N.MSG), s=hx(s))


def on(norm, samples, msg):
    """A chosen key and a signature with exactly this norm."""
    keep = N.PARAMS[512]
    N.PARAMS[512] = (*keep[:2], norm, *keep[3:])
    try:
        return next(c for c in N.remade(512, samples, msg, fixed=True) if c[0] == "accept: norm on the bound")[1:]
    finally:
        N.PARAMS[512] = keep


def key_where(good, msg):
    """A chosen key that meets a condition, with a short signature."""
    rng, (ev, inv, _) = random.Random(9), N.F.ring(512)
    while True:
        s1, s2 = ([round(rng.gauss(0, 150)) for _ in range(512)] for _ in "12")
        e2 = ev @ (np.array(s2) % Q) % Q
        if (e2 == 0).any():
            continue
        t = rng.randbytes(40)
        c = np.array([x % Q for x in N.shake(t, msg) if x < 5 * Q][:512])
        h = [int(x) for x in inv @ ((ev @ ((c - np.array(s1)) % Q) % Q) * np.array([pow(int(x), -1, Q) for x in e2]) % Q) % Q]
        if good(h):
            return t, [x % Q for x in s2], h


BOUND, M32 = N.PARAMS[512][2], b"pay the owner".ljust(32, b"\0")


def quantum(m, t, s, h):
    return dict(p=hx(b"\x09\x01" + H.raw(h)), m=hx(m), s=hx(t + H.raw(s)))


def cases():
    t, s, h = key_where(lambda h: 0 in h, M32)
    zero = quantum(M32, t, s, [Q if i == h.index(0) else x for i, x in enumerate(h)])
    t, s, h = key_where(lambda h: h[-1] % 256 == 0, M32)
    short = quantum(M32, t, s, h)
    short["p"] = short["p"][:-2]
    m, t, s, h = on(BOUND - 1, N.keccak_list(K.tetration_stream), N.MSG)
    below = dict(p=hx(H.raw(h)), m=hx(m), t=hx(t), s=hx(H.raw(s)))
    return dict(atlas=[("tree type 4, height 0", False, lms(4, 0)), ("tree type 10, height 30", False, lms(10, 30))],
                quantum=[("norm one below the bound", True, quantum(*on(BOUND - 1, N.shake, M32))), ("key field 0 written as q", False, zero),
                         ("key one byte shorter, the byte was zero", False, short)],
                tetration=[("norm one below the bound", True, below)])


if __name__ == "__main__":
    judged = [r for r in csv.DictReader(open(H.HERE / "results/holdout_judge.csv", encoding="utf-8")) if r["new"] == "True" and r["caught"] == "False" and r["majority"] == "CAN"]
    with open(H.HERE / "results/holdout_witness.csv", "w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(["id", "input", "standard", "original", "mutant", "changes"])
        for name, new in cases().items():
            t = H.ready(name)
            pool = {f"{name}-{p[6]}": p for p in A.mutants(t)}
            ids = [r["id"] for r in judged if r["target"] == name]
            t["test"] = t["test"][:t["test"].index("    function test_detect()")] + H.FUZZ
            run = H.workers(name, "w", t, H.fuzz_doc(name, t, [c for _, _, c in new]))
            st, base, _ = run(None)
            assert st == "ran" and all((b == "1") == ok for b, (_, ok, _) in zip(base, new)), (name, st, base)
            word = {"1": "accepts", "0": "rejects"}
            with ThreadPoolExecutor(A.WORKERS) as ex:
                for i, (st, bits, _) in zip(ids, ex.map(run, [pool[i] for i in ids])):
                    assert st == "ran", (i, st)
                    for k, (label, ok, _) in enumerate(new):
                        if bits[k] != base[k]:
                            w.writerow([i, label, "accept" if ok else "reject", word[base[k]], word[bits[k]], "yes"])
                    print(i, base, bits, "CHANGES" if bits != base else "NO WITNESS", flush=True)
