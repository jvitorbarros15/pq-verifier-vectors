"""The GitHub searches behind the census, run again with a record. Writes results/census_search.csv (hits per query) and census_search_private.csv (the repositories, not released: one project has not answered our report). Reads listings only."""
import csv, json, subprocess, time
from pathlib import Path
CODE = ["Falcon512 verify extension:sol", "HashToPoint falcon extension:sol", "12289 falcon verify extension:sol", "34034726 extension:sol", "70265242 extension:sol",
        "FNDSA verify extension:sol", "LMOTS extension:sol", "LMS_SHA256 extension:sol", "HSS LMS verify extension:sol", "8554 LMS signature extension:sol"]
REPO = ["falcon solidity", "falcon-512 solidity", "falcon ethereum verifier", "fn-dsa solidity", "lms solidity", "hash-based signature solidity", "leighton-micali ethereum", "post-quantum signature solidity"]
rows = []
for kind, qs in (("code", CODE), ("repo", REPO)):
    for q in qs:
        args = ["gh", "api", "-X", "GET", "search/code" if kind == "code" else "search/repositories", "-f", "q=" + q, "-F", "per_page=100"]
        p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8")
        if p.returncode: rows.append([kind, q, "", "error: " + p.stderr.strip()[:120], ""]); print(q, p.stderr.strip()[:120]); time.sleep(8); continue
        d = json.loads(p.stdout)
        found = {}
        for x in d["items"]: found.setdefault(x["repository"]["full_name"] if kind == "code" else x["full_name"], []).append(x.get("path", ""))
        print(kind, q, "total", d["total_count"], "read", len(d["items"]), "repositories", len(found), flush=True)
        for r, f in sorted(found.items()): rows.append([kind, q, d["total_count"], r, " ".join(f[:3])])
        time.sleep(7 if kind == "code" else 2)
OUT = Path(__file__).resolve().parent / "results"
with open(OUT / "census_search_private.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["kind", "query", "total", "repository", "first_files"]); w.writerows(rows)
with open(OUT / "census_search.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["kind", "query", "date", "hits", "repositories"])
    for kind, q in [("code", q) for q in CODE] + [("repo", q) for q in REPO]:
        hit = [r for r in rows if r[:2] == [kind, q]]
        w.writerow([kind, q, time.strftime("%Y-%m-%d"), hit[0][2] if hit else 0, len(hit)])
print(len({r[3] for r in rows}), "repositories")
