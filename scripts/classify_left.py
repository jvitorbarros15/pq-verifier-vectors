"""Class of each mechanical mutant that survives the valid vectors and that no failing vector, check vector or repository
test catches (and, for LMS, no lemma). Rules are by line and edit, from reading the code; "proved" marks the classes
settled by an exhaustive test (lane_equiv.py, refill_equiv.py), all others are argued. Usage: python classify_left.py"""
import csv
import hashlib
import os
from collections import Counter

import auto_mutants as A

EQ, RED, ONE, STRICT, DEPLOY, OTHER, OPEN = ("equivalent", "redundant", "Falcon-1024 only", "stricter only", "helper contract", "reads past the input", "open")
RULES = {
    "lms": [
        ((44, 51, 146, 148, 150, 152, 158, 160), "0", "1", EQ, "a value returned with false, never read"),
        ((228, 252, 279, 299, 315), "32", "33", EQ, "output size of the SHA-256 call, which returns 32 bytes"),
        ((228, 252, 279, 299, 315), "0", "1", EQ, "revert data of a SHA-256 call, which does not fail"),
        ((246, 260, 261, 340), None, None, EQ, "size of a scratch allocation"),
        ((335,), None, None, EQ, "bits of I that a later store overwrites"),
        ((171,), None, None, EQ, "argument read only past n bytes, never reached in the checksum"),
        ((183,), None, None, EQ, "branch reached only when the index is at least n"),
        ((267,), None, None, EQ, "an extra chain step written past the hashed range"),
        ((50,), None, None, EQ, "type 9 is caught by the branch before"),
        ((64, 66, 67, 76, 80, 123, 127, 130, 134, 136, 146, 148, 150, 152, 158, 160), None, None, RED, "a later length or parameter check rejects the same inputs"),
    ],
    "fndsa": [
        ((37,), None, None, EQ, "p.n is never read"),
        ((38,), None, None, ONE, "parameters of Falcon-1024; the vectors are Falcon-512"),
        ((49, 111), "==", "<=", EQ, "the same test on an unsigned value"),
        ((76,), "7", "6", EQ, "the same length for n divisible by 8"),
        ((76, 111), "0", "1", EQ, "a value returned with false, never read"),
        ((79, 128), "1", "2", EQ, "any non-zero value is true"),
        ((84,), None, None, EQ, "the offset is even, so bit 0 is never set"),
        ((116,), None, None, EQ, "the extra bit leaves the 16-bit window before it is read"),
        ((134,), "8", "9", EQ, "proved by exhaustion (refill_equiv.py): the refill starts from an empty buffer"),
        ((181,), None, None, EQ, "extra hash coefficients that are never read"),
        ((185,), None, None, EQ, "the extra byte is overwritten by the message"),
        ((194, 203), None, None, EQ, "the counter never passes n"),
        ((52, 76, 111), None, None, RED, "a later length check or the decoder rejects the same inputs"),
        ((80, 162, 249), None, None, STRICT, "can only add a rejection (for 249 the norm only grows)"),
        ((120, 130), None, None, OTHER, "reads one byte past the signature body"),
    ],
    "falcon8": [
        ((30, 45, 56, 57, 59), None, None, DEPLOY, "integrity or failure of the hash helper, not of the input"),
        ((49,), None, None, OTHER, "a key of 31 words, completed with zeros past the calldata"),
        ((117,), None, None, EQ, "the replicated path is never taken"),
        ((104, 107, 146, 149), None, None, EQ, "buffer size or a uniform shift of the buffer"),
        ((144,), None, None, RED, "s1 always has 32 words"),
        ((178,), None, None, EQ, "bit 0 of b is always zero"),
        ((185, 206, 212), None, None, EQ, "the counter never passes the length"),
        ((193,), "11", "12", STRICT, "proved by exhaustion: the norm only grows"),
        ((193,), None, None, EQ, "proved by exhaustion: same result on every field value"),
        ((196,), "12289", "12290", STRICT, "proved by exhaustion: the norm only grows"),
        ((229, 231), None, None, EQ, "the same test on an unsigned value"),
        ((246,), None, None, RED, "the entry contract checks both lengths first"),
    ],
}


def classify(t, line, old, new):
    for lines, o, n, cls, why in RULES[t]:
        if line in lines and (o is None or old.strip() == o) and (n is None or new.strip() == n):
            return cls, why
    return OPEN, ""


def main():
    hdir = os.path.join(A.HERE, "results")
    rd = lambda f: {r["id"]: r for r in csv.DictReader(open(os.path.join(hdir, f), encoding="utf-8"))} if os.path.exists(os.path.join(hdir, f)) else {}
    hit = lambda r: bool(r and (r["accepted"] or r["failed_valid"]))
    rows = []
    for t in RULES:
        a, c1, c2, su, hal = (rd(f"auto_{t}{x}.csv") for x in ("", "_checks", "_checks_2", "_suite", "_halmos"))
        for i in c1:
            caught = a[i]["accepted"] or hit(c1[i]) or hit(c2.get(i)) or su.get(i, {}).get("suite") == "fail" or hal.get(i, {}).get("halmos", "").startswith("fail")
            if not caught:
                cls, why = classify(t, int(a[i]["line"]), a[i]["old"], a[i]["new"])
                rows.append(dict(target=t, id=i, file=a[i]["file"], line=a[i]["line"], old=a[i]["old"], new=a[i]["new"], cls=cls, why=why))
    with open(os.path.join(hdir, "auto_left.csv"), "w", newline="", encoding="utf-8") as fo:
        w = csv.DictWriter(fo, rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    for t in RULES:
        print(t, sum(r["target"] == t for r in rows), dict(Counter(r["cls"] for r in rows if r["target"] == t)))
    for r in rows:
        if r["cls"] == "open":
            print("  open", r["id"], r["line"], r["old"][:40], "->", r["new"][:30])


if __name__ == "__main__":
    main()
