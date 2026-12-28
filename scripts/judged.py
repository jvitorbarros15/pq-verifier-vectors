"""One rule for every survivor: can the edit change accept or reject at the entry point, with the deployed helper? results/judged.csv.

A mutant that some vector separates can. The rest follow the reading in auto_left.csv, auto_left_kbryan.csv and REST below; false and revert are
the same answer. Reads past the input, stricter edits and Falcon-1024 parameters count as able to, because an input or a caller could show them.
Usage: python judged.py"""
from config import ROOT
import csv
from collections import Counter
from pathlib import Path

HERE = ROOT
D = lambda f: {x["id"]: x for x in csv.DictReader(open(HERE / f"results/{f}.csv", encoding="utf-8"))}
hit = lambda x: bool(x["failed_valid"] or x["accepted"])
OUT = {"equivalent", "redundant", "helper contract"}
REST = {"lms": ("redundant", "length helpers: the caller or parseLMS rejects the same inputs, or the changed value goes with false"),
        "fndsa49": ("equivalent", "an empty key reverts instead of returning false"),
        "fndsa": ("redundant", "verify always passes a key body of 14n/8 bytes, so the branch is not reached"),
        "fndsa-2e9cee": ("equivalent", "the field n of the parameters is never read"), "fndsa-9cb7c4": ("equivalent", "the field n of the parameters is never read"),
        "falcon8-80c600": ("helper contract", "constructor check of the helper"), "falcon8-b6cd8c": ("helper contract", "constructor check of the helper"),
        "falcon8-2830af": ("equivalent", "every value the verifier can produce tried in lane_equiv.py"),
        "falcon8-23bd74": ("equivalent", "a buffer one byte off, in memory that a call has not used before"),
        "falcon8-07a4e5": ("equivalent", "a buffer one byte short per block, in memory that a call has not used before")}


def table():
    left, rows = D("auto_left") | D("auto_left_kbryan"), []
    for t in ("lms", "fndsa", "falcon8", "kbryan"):
        base = {i: x for i, x in D(f"auto_{t}").items() if x["status"] == "ran" and not x["failed_valid"]}
        S = lambda n: {i for i, x in D(f"auto_{t}{n}").items() if hit(x)}
        src = lambda k: {i for i, x in base.items() if any(y.startswith(k + ":") for y in x["accepted"].split())}
        third = src("botan") | src("skale") | (S("_atlas") if t in ("lms", "kbryan") else set()) | (S("_acvp") if t == "lms" else set())
        r1, r2 = S("_checks"), S("_checks_2")
        r3 = S("_checks_3") if t != "falcon8" else set()
        suite = {i for i, x in D(f"auto_{t}_suite").items() if x["suite"] != "pass"}
        proof = {i for i, x in D("auto_lms_halmos").items() if not x["halmos"].startswith("pass")} if t == "lms" else set()
        vec = third | src("ours") | r1 | r2 | r3 | S("_random")
        for i, x in base.items():
            if i in vec:
                cls, why = "changes an answer", "shown by a vector"
                assert i not in left or left[i]["cls"] not in OUT, i
            elif i in left and i not in REST:
                cls, why = left[i]["cls"], left[i]["why"]
            else:
                cls, why = REST.get(i) or REST["fndsa49" if t == "fndsa" and x["line"] == "49" else t]
            rows.append(dict(target=t, id=i, line=x["line"], operator=x["operator"], can=cls not in OUT, cls=cls, why=why, third=i in third, ours_before=i in src("ours"),
                             round1=i in r1, round2=i in r2, round3=i in r3, suite=i in suite, proofs=i in proof))
    return rows


if __name__ == "__main__":
    rows = table()
    with open(HERE / "results/judged.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    for t in ("lms", "fndsa", "falcon8", "kbryan", "first three"):
        r = [x for x in rows if x["target"] == t or t == "first three" and x["target"] != "kbryan"]
        c = [x for x in r if x["can"]]
        n = lambda g, s=c: sum(bool(g(x)) for x in s)
        print(t, "survive", len(r), "can change", len(c), "| third", n(lambda x: x["third"]), "ours before", n(lambda x: x["ours_before"]), "either", n(lambda x: x["third"] or x["ours_before"]),
              "round 1", n(lambda x: x["round1"]), "rounds 1+2", n(lambda x: x["round1"] or x["round2"]), "+3", n(lambda x: x["round1"] or x["round2"] or x["round3"]),
              "suite", n(lambda x: x["suite"]), "of all", n(lambda x: x["suite"], r), "proofs", n(lambda x: x["proofs"]), "of all", n(lambda x: x["proofs"], r),
              "| suite not 1+2", n(lambda x: x["suite"] and not (x["round1"] or x["round2"])), Counter(x["cls"] for x in r))
        g = lambda x: x["round1"] or x["round2"]
        print("   none:", n(lambda x: not (g(x) or x["third"] or x["ours_before"] or x["suite"] or x["proofs"])))
