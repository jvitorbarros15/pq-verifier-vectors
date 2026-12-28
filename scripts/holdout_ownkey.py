"""A fuzzer that makes its own Falcon key for every case, for the two Falcon verifiers of the registered test. Written after the results were known
(post hoc), because the field fuzzer changes signatures of fixed keys and never lands near the norm bound.

A case: draw s1 and s2, choose the squared norm, solve h = (HashToPoint(salt, message) - s1) / s2. Half of the cases have norm = bound + d with d in
-3..3; the others a norm between 0.5 and 1.5 times the bound. One case in four then gets one field edit of the field fuzzer.
Same number of cases per seed and the same ten seeds as the other fuzzers. Expected answers come from the specification, not from the original code.
Usage: python holdout_ownkey.py quantum|tetration     Writes results/holdout_<target>_ownkey.csv"""
import csv
import random
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import numpy as np

import auto_mutants as A
import census_new as N
import holdout as H

hx, K, Q, F = H.hx, H.K, H.Q, N.F
BOUND = N.PARAMS[512][2]
EV, INV, MUL = F.ring(512)


def case(name, rng):
    """(fields of the target, squared norm)"""
    samples = N.shake if name == "quantum" else N.keccak_list(K.tetration_stream)
    msg = rng.randbytes(32) if name == "quantum" else rng.randbytes(rng.choice((0, 1, 32, 64, 200)))
    norm = BOUND + rng.randint(-3, 3) if rng.random() < .5 else round(BOUND * rng.uniform(.5, 1.5))
    sd = (.75 * norm / 1024) ** .5
    while True:
        s2 = [round(rng.gauss(0, sd)) for _ in range(512)]
        s1 = [round(rng.gauss(0, sd)) for _ in range(512)]
        room = norm - sum(x * x for x in s2)
        s1 = N.C.exact(room, s1) if room - sum(x * x for x in s1[:-4]) > 400 else None
        e2 = EV @ (np.array(s2) % Q) % Q
        if s1 and max(map(abs, s1)) <= Q // 2 and not (e2 == 0).any():
            break
    t = rng.randbytes(40)
    c = np.array([x % Q for x in samples(t, msg) if x < 5 * Q][:512])
    h = [int(x) for x in INV @ ((EV @ ((c - np.array(s1)) % Q) % Q) * np.array([pow(int(x), -1, Q) for x in e2]) % Q) % Q]
    s = [x % Q for x in s2]
    assert F.norm(s, h, c, MUL) == norm
    if name == "quantum":
        return dict(p=hx(b"\x09\x01" + H.raw(h)), m=hx(msg), s=hx(t + H.raw(s))), norm
    return dict(p=hx(H.raw(h)), m=hx(msg), t=hx(t), s=hx(H.raw(s))), norm


def cases(name, size):
    out = []
    for seed in H.Z.SEEDS:
        rng = random.Random(f"ownkey{seed}")
        for _ in range(size):
            c, norm = case(name, rng)
            edited = rng.random() < .25
            if edited:
                c = H.field_case(name, rng, c)
                if name == "quantum":
                    c["m"] = hx(H.unhex(c["m"])[:32].ljust(32, b"\0"))
            out.append((c, None if edited else norm <= BOUND))
    return out


if __name__ == "__main__":
    name = sys.argv[1]
    t = H.ready(name)
    size = 10 * sum(not c[2] and c[0] in ("r1", "r2") for c in t["cases"])
    made = cases(name, size)
    keep = {r["id"] for r in csv.DictReader(open(H.HERE / f"results/holdout_{name}.csv", encoding="utf-8")) if r["status"] == "ran" and r["failed_valid"] == "0"}
    picked = [p for p in A.mutants(t) if f"{name}-{p[6]}" in keep]
    t["test"] = t["test"][:t["test"].index("    function test_detect()")] + H.FUZZ
    run = H.workers(name, "own", t, H.fuzz_doc(name, t, [c for c, _ in made]))
    st, base, _ = run(None)
    assert st == "ran" and len(base) == len(made), (st, len(base))
    wrong = [i for i, (_, want) in enumerate(made) if want is not None and (base[i] == "1") != want]
    print("cases per seed", size, "not edited", sum(w is not None for _, w in made), dict(Counter(w for _, w in made)), "accepted by the original", base.count("1"),
          "original against the specification: wrong on", len(wrong), "mutants", len(picked), flush=True)
    with open(H.HERE / f"results/holdout_{name}_ownkey.csv", "w", newline="", encoding="utf-8") as fo, ThreadPoolExecutor(A.WORKERS) as ex:
        w = csv.writer(fo)
        w.writerow(["id", "status", "cases_per_seed", "seeds", "different"])
        for p, (st, bits, _) in zip(picked, ex.map(run, picked)):
            full = st == "ran" and len(bits) == len(made)
            diff = [k for k in range(len(made)) if bits[k] != base[k]] if full else []
            w.writerow([f"{name}-{p[6]}", "ran" if full else "incomplete" if st == "ran" else st[:200], size, " ".join(map(str, sorted({k // size + 1 for k in diff}))), len(diff)])
            fo.flush()
            print(p[6], st[:200], len(diff), flush=True)
