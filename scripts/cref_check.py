"""Our vectors on reference code in C: Cisco's hash-sigs (LMS and HSS, 32-byte sets) and the Falcon reference code of the NIST submission.

hash-sigs is the copy at commit 7768828 inside atlas-omni-wallet, whose C files have the git hashes of the upstream commit. The Falcon code is
the copy inside ETHFALCON, which adds functions to it; our driver uses the decoders, the hash to a point and the norm check.
Both need a C compiler: python -m ziglang cc, in its own environment.
Usage: python cref_check.py"""
from config import TOOLS
import csv
import json
import subprocess
from pathlib import Path

import auto_mutants as A

HERE, SRC = Path(__file__).resolve().parent, A.SRC
OUT = TOOLS / "build/cref"
CC = [str(TOOLS / "zig-env/Scripts/python.exe"), "-m", "ziglang", "cc", "-O2", "-w"]
SETS = {f: json.loads((HERE / f"vectors/check_vectors{f}.json").read_text()) for f in ("", "_2", "_3")}
bare = lambda x: x[2:] or "-"


def build():
    OUT.mkdir(parents=True, exist_ok=True)
    h, f = SRC / "census-ext/atlas-omni-wallet/torture/vendor/hash-sigs", SRC / "falcon8/falcon/nistfalcon/src"
    d = OUT / "hash-sigs"
    d.mkdir(exist_ok=True)
    for x in (*h.glob("*.c"), *h.glob("*.h")):
        (d / x.name).write_bytes(x.read_bytes().replace(b"#define USE_OPENSSL 1", b"#define USE_OPENSSL 0"))     # its own SHA-256
    names = "hss_verify hss_verify_inc hss_common hss_thread_single hss_zeroize lm_common lm_ots_common lm_ots_verify lm_verify endian hash sha256".split()
    subprocess.run([*CC, f"-I{d}", HERE / "cref/run_lms.c", *(d / f"{n}.c" for n in names), "-o", OUT / "lms.exe"], check=True)
    names = "codec common fft fpr rng shake vrfy keccak_prng keccak256".split()
    subprocess.run([*CC, f"-I{f}", HERE / "cref/run_falcon.c", *(f / f"{n}.c" for n in names), "-o", OUT / "falcon.exe"], check=True)


def ask(exe, cases):
    text = "".join(f"{bare(k)} {bare(m)} {bare(s)}\n" for k, m, s in cases)
    p = subprocess.run([OUT / exe], input=text, capture_output=True, text=True, timeout=120)
    got = p.stdout.split()
    assert p.returncode == 0 and len(got) == len(cases), (p.returncode, len(got), len(cases), p.stderr[-300:])
    return [g == "1" for g in got]


def lms_case(hss, p, m, s):
    return (p, m, s) if hss else ("0x00000001" + p[2:], m, "0x00000000" + s[2:])


def main():
    build()
    t = A.lms_target()["cases"]
    known = [c for c in t if int((c[3]["p"][10:18] if c[3]["hss"] else c[3]["p"][2:10]) or "0", 16) < 10]
    got = ask("lms.exe", [lms_case(c[3]["hss"], c[3]["p"], c[3]["m"], c[3]["s"]) for c in known])
    print("control, LMS: official valid", sum(g for g, c in zip(got, known) if c[2]), "of", sum(c[2] for c in known), "| failing accepted", sum(g for g, c in zip(got, known) if not c[2]), "of", sum(not c[2] for c in known))
    t = [c for c in A.fndsa_target()["cases"] if c[0] == "skale"]
    got = ask("falcon.exe", [(c[3]["p"], c[3]["m"], c[3]["s"]) for c in t])
    print("control, Falcon: SKALE's vectors with the expected answer", sum(g == c[2] for g, c in zip(got, t)), "of", len(t), [c[1] for g, c in zip(got, t) if g != c[2]])
    rows = []
    for f, vs in SETS.items():
        for v in vs:
            s, exe, why = v["scheme"], None, ""
            if s in ("LMS", "HSS"):
                key = v["publicKey"][2 + 8 * (s == "HSS"):]
                kt = int(key[:8] or "0", 16)
                size = len(key) // 2
                if size != 56 and (kt < 10 or size != 48):
                    why = "the C function takes no key length"
                elif 10 <= kt < 15:
                    why = "24-byte sets are not in this version"
                else:
                    exe, case = "lms.exe", lms_case(s == "HSS", v["publicKey"], v["message"], v["signature"])
            elif s == "Falcon-512 packed":
                why = "falcon8's own format"
            else:
                exe, case = "falcon.exe", (v["publicKey"], v["message"], v["signature"])
            r = dict(round=f[1:] or 1, scheme=s, check=v["check"], expected=v["expected"], reference="", agrees="", note=why)
            if exe:
                r["reference"] = "accept" if ask(exe, [case])[0] else "reject"
                r["agrees"] = r["reference"] == v["expected"]
            rows.append(r)
    with open(HERE / "results/cref_check.csv", "w", newline="", encoding="utf-8") as fo:
        w = csv.DictWriter(fo, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    for fam in ("LMS", "HSS", "Falcon"):
        r = [x for x in rows if x["scheme"].startswith(fam)]
        ran = [x for x in r if x["reference"]]
        print(fam, "vectors", len(r), "run", len(ran), "agree", sum(x["agrees"] for x in ran), "| differ:", [x["check"] for x in ran if not x["agrees"]], "| not run:", [(x["check"], x["note"]) for x in r if not x["reference"]])


if __name__ == "__main__":
    main()
