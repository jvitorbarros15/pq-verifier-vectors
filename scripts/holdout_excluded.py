"""Why each of the 60 excluded mutants of the registered test cannot change an answer: one short argument each, that a reader can check on the source,
and a computation where the argument is finite. Usage: python holdout_excluded.py     Writes results/holdout_excluded.csv"""
import csv
import random
from concurrent.futures import ThreadPoolExecutor

import auto_mutants as A
import holdout as H

TRUNC = "the slice is one byte longer, still inside the input, and the conversion keeps the same first bytes"
OUTSIZE = "the SHA-256 precompile returns 32 bytes, so a 33-byte output window receives the same 32"
REVERT = "only the data returned with a revert changes, and a revert is a rejection whatever it returns"
SQUARE = "only the coefficient 6144 (or 6145) is folded differently, and either square alone exceeds the bound, so both versions reject"
UNUSED = "the constant is never used"
Y = "only the offset of this slice is used, never its length; its end is still inside the signature, whose length is already checked"
WHY = {
    "atlas": {
        "2a376e c67d4e ff1c48": ("later check", "the exact length test six lines on needs 1132 + 32h >= 1292 bytes, so lengths near 1132 are refused either way"),
        "7c35bf d525ff 0e785f 4b23c2 f48f6c": ("same value", TRUNC),
        "660234": ("same value", "q >> h is unsigned, so > 0 and != 0 agree"),
        "a51be6 72910b": ("same value", OUTSIZE),
        "cd329e 2b5df9 cf2cbd a9e013": ("revert data", REVERT),
        "c99a8f": ("memory layout", "the buffers start at a higher address; every byte that is hashed is written first, so the old contents do not matter"),
        "8b2192 6491f1": ("memory layout", "kbuf moves by one byte; buf uses 86 bytes, so the two still do not overlap"),
        "466e09 69b797": ("memory layout", "mbuf moves by one byte; it is hashed before kbuf is written and starts after its 1110 bytes"),
        "459f7a": ("memory layout", "the extra byte is the first of the message, which the next line writes, or lies after the 54 hashed bytes if the message is empty"),
        "d022dd 105179": ("memory layout", "a 35th chain is computed and stored at bytes 1110 to 1141 of kbuf, after the 1110 that are hashed and before mbuf"),
        "e89fdb": ("memory layout", "the extra byte is byte 55 of buf, and 55 bytes (0 to 54) are hashed; later uses write it first"),
        "277ef7": ("memory layout", "the extra byte is byte 54 of buf, which the next line overwrites"),
        "4bf86f": ("memory layout", "the extra byte is byte 86 of buf, and 86 bytes (0 to 85) are hashed; kbuf starts at 96 and is no longer needed"),
    },
    "coldai": {
        "a73cc8": ("later check", "a shorter signature reaches a slice that ends at byte 2508, so the call reverts, or an earlier check refuses it"),
        "7c2c6b 92d867 6b38c2 06fb1e": ("same value", TRUNC),
        "22138c 15aea3 072389 f8545a": ("same value", Y),
        "f6631b": ("same value", "node & 1 is 0 or 1, so >= 1 and == 1 agree"),
        "93165f a0ff3c": ("memory layout", "54, 55 and 56 bytes all take 64 bytes of memory; the length field of buf is never read and the hash takes 55 bytes"),
        "724c29": ("memory layout", "the 68th step writes from byte 2166 of pub on, after its data, over padding and the first 22 bytes of the length field of buf, which is never read again"),
        "e2d03a": ("memory layout", "the extra byte is byte 55 of buf, and 55 bytes (0 to 54) are hashed"),
        "97c7dc": ("same value", "it writes i >> 8 = 0 into a zero byte of the length field of buf; byte 20, no longer written, is already zero"),
        "af1ba3 c6c9f9": ("same value", "i is at most 66, so i >> 7, i >> 8 and i >> 9 are all zero"),
        "ddd9e5": ("same value", "it writes zero at byte 21, which the next line overwrites; byte 20, no longer written, is already zero"),
        "0d82bc": ("same value", OUTSIZE),
        "0859ee": ("gas", "the SHA-256 precompile fails only when gas runs out, and the rule gives the call far more gas than it needs"),
    },
    "quantum": {"7b639c 020b27": ("bound", SQUARE), "32dacf d9882f": ("same value", "j is even, so all three conditions first hold at j = 136")},
    "tetration": {
        "d596fd c392e2 b51133 a20264": ("bound", SQUARE),
        "0991d4 7c3a7c": ("unused", UNUSED),
        "071a98": ("same value", "the 513th element is never read: nTT splits by length / 2 and the other loops stop at 512"),
        "169b77": ("same value", "j grows by one and goes back to 0 at 16, so it never passes 16"),
        "13e6cc": ("later check", "a shorter s1 is read out of bounds in the loop of 512 steps, which reverts"),
        "a10bf0": ("later check", "the transform of a shorter key has at most 256 elements, and mulNTT asserts equal lengths"),
    },
}
KIND = {(n, i): v for n, d in WHY.items() for k, v in d.items() for i in k.split()}
CHECK = {}


def finite():
    """The arguments that are a finite computation."""
    lengths = all({s for s in range(3000) if s >= low and s == 1132 + 32 * 5 * (t - 4)} == {1132 + 160 * (t - 4)} for low in (1131, 1132, 1133) for t in range(5, 10))
    CHECK.update({("atlas", i): "all lengths below 3000, all five types" for i in "2a376e c67d4e ff1c48".split() if lengths})
    if min(6143 ** 2, 6144 ** 2, 6145 ** 2) > H.N.PARAMS[512][2]:
        CHECK.update({k: "arithmetic" for k, v in KIND.items() if v[0] == "bound"})
    if all(i >> s == 0 for i in range(68) for s in (7, 8, 9)):
        CHECK.update({("coldai", i): "all i" for i in "97c7dc af1ba3 c6c9f9 ddd9e5".split()})
    if all((j >= 136) == (j + 1 >= 136) == (j + 1 > 136) for j in range(0, 138, 2)):
        CHECK.update({("quantum", i): "all j" for i in "32dacf d9882f".split()})


def sweep(name, wanted, make, sizes):
    """Runs mutants on every shorter input: all must be refused."""
    t = H.ready(name)
    pool = {p[6]: p for p in A.mutants(t)}
    c = next(c[3] for c in t["cases"] if c[0] == "honest")
    t["test"] = t["test"][:t["test"].index("    function test_detect()")] + H.FUZZ
    jobs = [(i, k) for i in wanted for k in range(0, len(sizes), 700)]

    def one(job):
        i, k = job
        part = [c, *(make(i, c, n) for n in sizes[k:k + 700])]
        st, bits, _ = H.workers(name, f"s{i}{k}_", dict(t), H.fuzz_doc(name, t, part))(pool[i])
        assert st == "ran" and len(bits) == len(part), (i, st)
        return i, bits[0] == "1" and "1" not in bits[1:]
    with ThreadPoolExecutor(2) as ex:
        done = list(ex.map(one, jobs))
    for i in wanted:
        assert all(ok for j, ok in done if j == i), i
        CHECK[name, i] = f"run on all {len(sizes)} shorter lengths"


if __name__ == "__main__":
    A.WORKERS = 1
    J = [r for r in csv.DictReader(open(H.HERE / "results/holdout_judge.csv", encoding="utf-8")) if r["new"] == "True" and r["majority"] == "CANNOT"]
    assert {(r["target"], r["id"].split("-")[1]) for r in J} == set(KIND) and len(J) == 60
    finite()
    cut = lambda x, n: x[:2 + 2 * n]
    sweep("tetration", ["13e6cc", "a10bf0"], lambda i, c, n: dict(c, **({"s": cut(c["s"], 2 * n)} if i == "13e6cc" else {"p": cut(c["p"], 2 * n)})), list(range(512)))
    sweep("coldai", ["a73cc8"], lambda i, c, n: dict(c, s=cut(c["s"], n)), list(range(2508)))
    with open(H.HERE / "results/holdout_excluded.csv", "w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(["id", "line", "edited_line", "kind", "why", "computed"])
        for name in WHY:
            t = H.ready(name)
            src = (t["base"] / t["file"]).read_text(encoding="utf-8").splitlines()
            for p in sorted(A.mutants(t), key=lambda p: p[2]):
                if (name, p[6]) in KIND:
                    line = next(b.strip() for a, b in zip(src, p[5].splitlines()) if a != b)
                    w.writerow([f"{name}-{p[6]}", p[2], line or "(deleted)", *KIND[name, p[6]], CHECK.get((name, p[6]), "")])
    kinds = [v[0] for v in KIND.values()]
    print(len(KIND), {k: kinds.count(k) for k in dict.fromkeys(kinds)}, "computed", len(CHECK))
