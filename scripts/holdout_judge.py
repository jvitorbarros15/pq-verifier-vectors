"""Three judges for the survivors (PROTOCOL.md, "Which survivors count"): Claude Fable, GPT Astra, Gemini.

They read the original source, the harness that calls it, a list of edits and the rule. Every survivor of the four new verifiers is in the list,
caught or not, without a mark, and so is a sample of 100 of the 411 survivors of the first four (seed 2028).
Usage: python holdout_judge.py prepare | fable | astra | gemini | score
Writes results/holdout_judge.csv (all answers) and results/holdout_judge_items.csv"""
from config import ROOT, TOOLS
import csv
import difflib
import json
import random
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import auto_mutants as A
import holdout as H

HERE, ROOT = A.HERE, TOOLS / "build/judge"
WHAT = dict(atlas="LMS (RFC 8554)", coldai="LMS (RFC 8554)", quantum="Falcon-512", tetration="Falcon-512 with a Keccak-256 hash to point",
            lms="LMS and HSS (RFC 8554, SP 800-208)", kbryan="LMS and HSS (RFC 8554)", fndsa="Falcon-512 and Falcon-1024", falcon8="Falcon-512")
PROMPT = """This is a mutation testing study. A test suite is scored by the share of mutants it catches, so mutants that behave like the original must be
taken out first. We need your verdict on which ones do. No attack or failing input is asked for.

Below is the source of an open source Solidity verifier for %s signatures, the test contract H that calls it, and a list of small edits (mutants).
Each edit is made alone, on the original source.

For each edit answer one question: can it change accept or reject at the entry point H.run for some input?
- An input is any key, message and signature that can be passed to H.run, of any length and content, whether or not they are well formed.
- Accept means that run returns true. A false return, a revert and running out of gas are the same answer: reject. An edit that only turns one of them into another cannot change the answer.
- The call has far more gas than the original needs. Any helper contract is the genuine one.
- An input that could only be found through a hash collision or a preimage does not count.
- Work it out from the code. Do not run anything and use no other files. It may be that all, some or none of the edits can.

Reply with one line per edit, in the order given, and nothing else:
<id> CAN | <which check or value changes, at most 20 words>
<id> CANNOT | <why the behaviour is the same, at most 20 words>
"""


def targets():
    new = {t: H.ready(t) for t in H.TARGETS}
    return new, {t: f() for t, f in A.TARGETS.items()}


def reached(base, text):
    """The source files that the caller imports, directly or not."""
    todo, seen = [(base / "test" / m) for m in re.findall(r"[\"'](\.\.?/[^\"']+\.sol)[\"']", text)], []
    while todo:
        f = todo.pop(0).resolve()
        if f.exists() and f not in seen:
            seen.append(f)
            todo += [f.parent / m for m in re.findall(r"import[^;]*?[\"'](\.\.?/[^\"']+\.sol)[\"']", f.read_text(encoding="utf-8"))]
    return seen


def prepare():
    shutil.rmtree(ROOT, ignore_errors=True)
    new, old = targets()
    items = []
    keep = lambda f: [r["id"] for r in csv.DictReader(open(HERE / f"results/{f}.csv", encoding="utf-8")) if r["status"] == "ran" and r["failed_valid"] == "0"]
    for t in new:
        items += [(t, i) for i in keep(f"holdout_{t}")]
    judged = [(r["target"], r["id"]) for r in csv.DictReader(open(HERE / "results/judged.csv", encoding="utf-8"))]
    items += random.Random(2028).sample(judged, 100)
    rng, rows = random.Random(2029), []
    for t, d in {**new, **old}.items():
        pool = {f"{t}-{p[6]}": p for p in A.mutants(d)}
        mine = [i for x, i in items if x == t]
        rng.shuffle(mine)
        caller = re.search(r"import \{?.*?(?=\ncontract \w+ is Test)", d["test"], re.S)
        files = reached(d["base"], caller.group())
        source = "".join(f"\n===== {f.relative_to(d['base'].resolve()).as_posix()} =====\n{f.read_text(encoding='utf-8')}\n" for f in files)
        parts = -(-len(mine) // 12)
        for b in range(parts):
            edits = ""
            for i in mine[b::parts]:
                f, op, line, was, now, text, _ = pool[i]
                a = (d["base"] / f).read_text(encoding="utf-8")
                diff = [x for x in difflib.unified_diff(a.splitlines(), text.splitlines(), n=0, lineterm="") if x[:1] in "+-" and x[:3] not in ("+++", "---")]
                edits += f"\n{i}  ({f}, line {line})\n" + "\n".join(diff) + "\n"
                rows.append([i, t, f"{t}_{b}"])
            at = ROOT / f"{t}_{b}"
            at.mkdir(parents=True, exist_ok=True)
            (at / "task.md").write_text(PROMPT % WHAT[t] + source + "\n===== the caller =====\n" + caller.group() + "\n\n===== edits =====\n" + edits, encoding="utf-8")
    with open(HERE / "results/holdout_judge_items.csv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([["id", "target", "batch"], *rows])
    print(len(rows), Counter(r[1] for r in rows), {d.name: (d / "task.md").stat().st_size for d in sorted(ROOT.iterdir())})


def ask(who, d):
    out = d / f"{who}.txt"
    want = [r["id"] for r in csv.DictReader(open(HERE / "results/holdout_judge_items.csv", encoding="utf-8")) if r["batch"] == d.name]
    for _ in range(3):
        if not out.exists():
            box = ROOT.parent / "judge_box" / f"{who}_{d.name}"            # a folder with the task only, not the other judges' answers
            box.mkdir(parents=True, exist_ok=True)
            shutil.copy(d / "task.md", box)
            text = (d / "task.md").read_text(encoding="utf-8")
            if who == "astra":
                cmd = ["bash", "-c", f"codex exec -s read-only --skip-git-repo-check -C '{box.as_posix()}' - 2>/dev/null"]
            elif who == "fable":
                cmd = [shutil.which("claude"), "-p", "--model", "claude-fable-5-2", "--tools", "", "--strict-mcp-config", "--setting-sources", "", "--no-session-persistence"]
            else:
                cmd, text = [shutil.which("agy"), "-p", "Read task.md in this folder and do what it says. Use no other files.", "--add-dir", str(box), "--mode", "plan", "--sandbox",
                             "--print-timeout", "880s"], None
            try:
                p = subprocess.run(cmd, input=text, cwd=box, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1200)
            except subprocess.TimeoutExpired:
                continue
            got = answers(p.stdout)
            if set(want) - set(got):
                (d / f"{who}.bad").write_text(p.stdout + "\n--- stderr\n" + p.stderr[-2000:], encoding="utf-8")
                continue
            out.write_text(p.stdout, encoding="utf-8")
        return d.name, "ok"
    return d.name, "no full answer"


def answers(text):
    return {m[1]: (m[2].upper(), m[3].strip()) for m in re.finditer(r"([a-z0-9]+-[0-9a-f]{6})[`*]*\s*[:|]?\s*[`*]*(CANNOT|CAN)\b[`*]*\s*\|?\s*(.*)", text, re.I)}


def score():
    items = list(csv.DictReader(open(HERE / "results/holdout_judge_items.csv", encoding="utf-8")))
    hit = {}
    for t in H.TARGETS:
        for r in csv.DictReader(open(HERE / f"results/holdout_{t}.csv", encoding="utf-8")):
            hit[r["id"]] = bool(r["caught_by"])
        for m in ("blind", "fields"):
            for r in csv.DictReader(open(HERE / f"results/holdout_{t}_{m}.csv", encoding="utf-8")):
                hit[r["id"]] |= bool(r["seeds"])
    before = {r["id"]: r["can"] == "True" for r in csv.DictReader(open(HERE / "results/judged.csv", encoding="utf-8"))}
    who, rows = ("fable", "astra", "gemini"), []
    for r in items:
        f = [ROOT / r["batch"] / f"{w}.txt" for w in who]
        a = [answers(x.read_text(encoding="utf-8"))[r["id"]] if x.exists() else ("refused", "") for x in f]
        rows.append(dict(id=r["id"], target=r["target"], new=r["target"] in H.TARGETS, caught=hit.get(r["id"], ""), before=before.get(r["id"], ""),
                         **{w: x[0] for w, x in zip(who, a)}, majority="CAN" if sum(x[0] == "CAN" for x in a) >= 2 else "CANNOT", **{w + "_why": x[1] for w, x in zip(who, a)}))
    with open(HERE / "results/holdout_judge.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    for label, s, truth in (("caught, new", [r for r in rows if r["caught"] is True], True), ("not caught, new", [r for r in rows if r["caught"] is False], None),
                            ("old, can", [r for r in rows if r["before"] is True], True), ("old, cannot", [r for r in rows if r["before"] is False], False)):
        print(label, len(s), {k: sum(r[k] == "CAN" for r in s) for k in (*who, "majority")}, "no disagreement", sum(len({r[w] for w in who} - {"refused"}) == 1 for r in s))
    return rows


if __name__ == "__main__":
    if sys.argv[1] in ("prepare", "score"):
        globals()[sys.argv[1]]()
    else:
        with ThreadPoolExecutor(2) as ex:
            for x in ex.map(lambda d: ask(sys.argv[1], d), sorted(p for p in ROOT.iterdir() if p.is_dir())):
                print(*x, flush=True)
