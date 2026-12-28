"""Every vector with the clause it tests and the surviving mutants it catches: results/trace.csv. Usage: python trace_vectors.py"""
from config import ROOT
import csv
import json
from collections import defaultdict
from pathlib import Path

HERE = ROOT


def clause(scheme, check):
    has = lambda *k: any(x in check for x in k)
    if scheme == "HSS":
        return "RFC 8554, Section 6.3 (HSS verification)"
    if scheme == "LMS":
        if has("one-time hash"):
            return "SP 800-208 (one hash for both layers)"
        if has("one-time type", "chain value", "randomizer"):
            return "RFC 8554, Algorithm 4b (one-time signature)"
        return "RFC 8554, Algorithm 6a (LMS verification)"
    if scheme == "Falcon-512 packed":
        return "falcon8's documented input format"
    if has("5q", "hash block", "message", "salt"):
        return "Falcon v1.2, HashToPoint"
    if has("norm", "s1", "s2 half", "half is too long", "bound"):
        return "Falcon v1.2, Verify (norm bound)"
    if has("key"):
        return "Falcon v1.2, public key format"
    return "Falcon v1.2, Decompress and signature format"


if __name__ == "__main__":
    hits = defaultdict(lambda: defaultdict(list))
    for t in ("lms", "fndsa", "falcon8", "kbryan"):
        for r in (1, 2, 3):
            for tail in ("", "_rejects"):
                p = HERE / f"results/auto_{t}_checks{'' if r == 1 else f'_{r}'}{tail}.csv"
                for x in csv.DictReader(open(p, encoding="utf-8")) if p.exists() else ():
                    for y in (x["accepted"] + " " + x["failed_valid"]).split():
                        ids = hits[r, y.split(":", 1)[1]][t]
                        if x["id"] not in ids:
                            ids.append(x["id"])
    rows = []
    for r in (1, 2, 3):
        for v in json.loads((HERE / f"vectors/check_vectors{'' if r == 1 else f'_{r}'}.json").read_text()):
            h = hits[r, v["check"].replace(" ", "_")]
            rows.append(dict(round=r, scheme=v["scheme"], check=v["check"], expected=v["expected"], clause=clause(v["scheme"], v["check"]),
                             **{t: " ".join(sorted(h[t])) for t in ("lms", "fndsa", "falcon8", "kbryan")}))
    with open(HERE / "results/trace.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    print(len(rows), "vectors,", sum(not any(x[t] for t in ("lms", "fndsa", "falcon8", "kbryan")) for x in rows), "catch no surviving mutant")
