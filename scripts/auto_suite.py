"""Run a repository's own forge tests on the mechanical mutants that no valid vector rejects (after auto_mutants.py).

Usage: python auto_suite.py lms|fndsa|falcon8|kbryan [--none]     (--none: only the unmutated copy, with its running time)
Writes results/auto_<target>_suite.csv. The fuzz seed is fixed. MUTANT_WORKERS sets the number of forge processes (default 2)."""
from config import TOOLS
import csv
import hashlib
import os
import re
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue

import auto_mutants as A

SUITE = dict(lms="test/LMS.t.sol", fndsa="test/FNDSA.t.sol", falcon8="test/falcon8.t.sol",
             kbryan="test/Lms{Differential,MemDifferential,RfcVectors,SignerKat}.t.sol")     # the four files that call src/LmsVerifier.sol
WORK = TOOLS / "build/auto_suite"
WORKERS = int(os.environ.get("MUTANT_WORKERS", "2"))


def main():
    name = sys.argv[1]
    t = A.TARGETS[name]()
    files = [t["file"], *t["extra"]]
    muts = {}
    for f in files:
        text = (t["base"] / f).read_text(encoding="utf-8")
        skip = range(text.index(t["skip"][0]), text.index(t["skip"][1])) if "skip" in t else ()
        for op, i, j, new in A.sites(text, t["lo"] if f == t["file"] else None, t["hi"] if f == t["file"] else None):
            if i in skip:
                continue
            muts[f"{name}-{hashlib.sha256(f'{f}{i}{new}'.encode()).hexdigest()[:6]}"] = (f, text[:i] + new + text[j:])
    free = Queue()
    for w in range(1 if "--none" in sys.argv else WORKERS):
        d = WORK / f"{name}{w}"
        shutil.copytree(t["base"], d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("out", "cache", ".git", "__pycache__", "script", "FNDSAVerifier*", "LMSEquivalence*" if name == "lms" else "proof"))
        for x in (d / "test").glob("*.t.sol"):
            if x.name != Path(SUITE[name]).name:
                x.unlink()
        if name == "kbryan":
            src = A.SRC / "census-ext/post-quantum-agent-authority/contracts/test"
            for f in [*src.glob("Lms*.t.sol"), *src.glob("utils/Lms*.sol"), *src.glob("vectors/*")]:
                if "N24" not in f.name:
                    (d / f.relative_to(src.parent)).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(f, d / f.relative_to(src.parent))
        if t.get("forge_std"):
            shutil.copytree(A.K.FORGE_STD, d / "lib/forge-std", dirs_exist_ok=True)
        free.put(d)

    def run(mid):
        d = free.get()
        try:
            for f in files:
                shutil.copy(t["base"] / f, d / f)
            if mid:
                (d / muts[mid][0]).write_text(muts[mid][1], encoding="utf-8")
            ok, log = A.F.run([A.F.FORGE, "test", "--threads", "2", "--fuzz-seed", "0x2026", "--match-path", SUITE[name]], d, 300)
        finally:
            free.put(d)
        failed = ["timeout"] if log == "TIMEOUT" else sorted(set(re.findall(r"(?m)^\[FAIL.*\] (\w+)\(", log)))
        return ("pass" if ok else "fail" if failed else "no answer: " + log[-300:]), failed

    t0 = time.time()
    st, failed = run(None)
    print("unmutated", st, failed, f"{time.time() - t0:.0f} s", flush=True)
    if "--none" in sys.argv:
        return
    assert st == "pass"
    ids = [r["id"] for r in csv.DictReader(open(A.HERE / f"results/auto_{name}.csv", encoding="utf-8")) if r["status"] == "ran" and not r["failed_valid"]]
    with ThreadPoolExecutor(WORKERS) as ex, open(A.HERE / f"results/auto_{name}_suite.csv", "w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(["id", "suite", "failed_tests"])
        for mid, (st, failed) in zip(ids, ex.map(run, ids)):
            w.writerow([mid, st, " ".join(failed)])
            fo.flush()
            print(mid, st[:200], *failed[:4], flush=True)


if __name__ == "__main__":
    main()
