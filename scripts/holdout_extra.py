"""20,000 more field-fuzzer cases for mutants that count and that neither rounds 1 to 3 nor the ten runs of the field fuzzer catch (PROTOCOL.md).
Usage: python holdout_extra.py <target> id [id ...]     Writes results/holdout_<target>_extra.csv"""
import csv
import random
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

import auto_mutants as A
import holdout as H

name, ids = sys.argv[1], sys.argv[2:]
t = H.ready(name)
valid = [c[3] for c in t["cases"] if c[2] and c[0] in ("honest", "official", "others")]
rng, cases = random.Random("extra"), []
for _ in range(20000):
    r = H.field_case(name, rng, rng.choice(valid))
    if name == "quantum":
        r["m"] = H.hx(H.unhex(r["m"])[:32].ljust(32, b"\0"))
    cases.append(r)
pool = {f"{name}-{p[6]}": p for p in A.mutants(t)}
t["test"] = t["test"][:t["test"].index("    function test_detect()")] + H.FUZZ
hits = defaultdict(int)
for k in range(0, 20000, 2000):
    part = cases[k:k + 2000]
    run = H.workers(name, "x", t, H.fuzz_doc(name, t, part))
    st, base, _ = run(None)
    assert st == "ran" and len(base) == 2000, st
    with ThreadPoolExecutor(A.WORKERS) as ex:
        for i, (st, bits, _) in zip(ids, ex.map(run, [pool[i] for i in ids])):
            assert st == "ran" and len(bits) == 2000, st
            hits[i] += sum(a != b for a, b in zip(bits, base))
    print(k, dict(hits), flush=True)
with open(H.HERE / f"results/holdout_{name}_extra.csv", "w", newline="", encoding="utf-8") as f:
    csv.writer(f).writerows([["id", "cases", "different"], *[[i, 20000, hits[i]] for i in ids]])
