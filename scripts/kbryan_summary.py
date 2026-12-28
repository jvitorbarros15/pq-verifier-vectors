"""Second blind test: which vector sets notice the KBryan mutants that valid vectors miss, and what Atlas's cases add on both LMS targets."""
from config import ROOT
import csv
from pathlib import Path

HERE = ROOT
R = lambda n, t: {x["id"]: x for x in csv.DictReader(open(HERE / f"results/auto_{n}{t}.csv", encoding="utf-8"))}
hit = lambda x: bool(x["failed_valid"] or x["accepted"])

for n in ("lms", "kbryan"):
    base = {i: x for i, x in R(n, "").items() if x["status"] == "ran" and not x["failed_valid"]}
    S = lambda t: {i for i, x in R(n, t).items() if hit(x)}
    old = {i for i, x in base.items() if x["accepted"]} | (S("_acvp") if n == "lms" else set())
    atlas, r1, r2, r3, blind = S("_atlas"), S("_checks"), S("_checks_2"), S("_checks_3"), S("_random")
    suite = {i for i, x in R(n, "_suite").items() if x["suite"] != "pass"}
    vec, every = r1 | r2, old | atlas | r1 | r2 | r3 | blind
    left = {x["id"]: x["cls"] for x in csv.DictReader(open(HERE / "results/auto_left_kbryan.csv", encoding="utf-8"))} if n == "kbryan" else {}
    print(n, "survivors", len(base), "| existing", len(old), "| Atlas", len(atlas), "new", len(atlas - old), "| blind", len(blind), "| round 1", len(r1), "| rounds 1 and 2", len(vec), "| existing or blind, not rounds 1 and 2", len((old | atlas | blind) - vec),
          "| round 3 adds", len(r3 - vec), "| own tests", len(suite), "without a vector", len(suite - vec), "of these round 3", len((suite & r3) - vec), "| rounds 1, 2 and tests miss", len(base) - len(vec | suite))
    if left:
        print("   own tests on mutants classed", {c: sum(left.get(i) == c for i in suite) for c in ("equivalent", "redundant")}, "| no vector catches", len(set(base) - every), "classed", len(left),
              "| judged able to change an answer", len(base) - len(left), "of these own tests", len(suite - set(left)))
