"""Run the LMS repository's symbolic lemmas (Halmos) on LMS mutants.

Usage: python auto_halmos.py [--hand] [--none]
Default: the mechanical mutants that no valid vector rejects. Each mutant gets parse and hssLengths, plus the lemmas of the
function it edits (checksum, digits, chain, chainStep, climb). The two W1 checksum lemmas need more than 14 GB and are skipped.
Writes results/auto_lms_halmos[_hand].csv."""
from config import HALMOS, TOOLS
import csv
import hashlib
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import auto_mutants as A

BASE = TOOLS / "build/halmos_lms"
WORK = TOOLS / "build/auto_halmos"
RANGES = [(165, 191, "check_(checksum|digits)_"), (192, 232, "check_chain"), (284, 321, "check_climb")]


def lemmas(line):
    extra = "|".join(p for lo, hi, p in RANGES if line and lo <= line <= hi)
    return f"^(check_parse|check_hssLengths{'|' + extra if extra else ''})(?!.*checksum_N(24|32)_W1)"


def run(text, line):
    shutil.copytree(BASE, WORK, dirs_exist_ok=True, ignore=shutil.ignore_patterns("out", "cache"))
    (WORK / "src/LMS.sol").write_text(text, encoding="utf-8")
    env = {**os.environ, "PYTHONUTF8": "1"}
    t0 = time.time()
    try:
        r = subprocess.run([HALMOS, "--match-contract", "LMSEquivalence", "--match-test", lemmas(line), "--loop", "300",
                            "--solver-timeout-assertion", "0"], cwd=WORK, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800)
        log = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
    except subprocess.TimeoutExpired:
        return "timeout", "", time.time() - t0
    fail = sorted(set(re.findall(r"\[(?:FAIL|TIMEOUT|ERROR)\] (\w+)", log)))
    if "Counterexample" in log and not fail:
        fail = ["unnamed"]
    npass = len(re.findall(r"\[PASS\]", log))
    if "Compiler run failed" in log or (not fail and not npass):
        return "no answer: " + log[-300:].replace("\n", " "), "", time.time() - t0
    return ("fail" if fail else "pass") + f" ({npass} passed)", " ".join(fail), time.time() - t0


def main():
    t = A.TARGETS["lms"]()
    orig = (t["base"] / t["file"]).read_text(encoding="utf-8")
    st, fail, s = run(orig, None)
    print("unmutated", st, fail, f"{s:.0f} s", flush=True)
    assert st.startswith("pass")
    if "--none" in sys.argv:
        return
    if "--hand" in sys.argv:
        todo = [(p[1], p[2], p[5]) for p in A.by_hand("lms", t)]
        out = "results/auto_lms_halmos_hand.csv"
    else:
        muts = {}
        for op, i, j, new in A.sites(orig, t["lo"], t["hi"]):
            muts[f"lms-{hashlib.sha256(f'{t['file']}{i}{new}'.encode()).hexdigest()[:6]}"] = (orig.count("\n", 0, i) + 1, orig[:i] + new + orig[j:])
        ids = [r["id"] for r in csv.DictReader(open(A.HERE / "results/auto_lms.csv", encoding="utf-8")) if r["status"] == "ran" and not r["failed_valid"]]
        todo = [(i, *muts[i]) for i in ids]
        out = "results/auto_lms_halmos.csv"
    with open(A.HERE / out, "w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(["id", "line", "halmos", "failed_lemmas", "seconds"])
        for mid, line, text in todo:
            st, fail, s = run(text, line)
            w.writerow([mid, line, st, fail, f"{s:.0f}"])
            fo.flush()
            print(mid, line, st[:120], fail, f"{s:.0f} s", flush=True)


if __name__ == "__main__":
    main()
