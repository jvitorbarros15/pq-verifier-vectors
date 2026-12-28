"""Two fuzzers that know no check, on the mutants that valid vectors miss: how many does each notice, over ten seeds?

blind: a valid vector with one part flipped, cut or extended (the change of auto_mutants.randoms, any seed).
fields: the same valid vectors split into the fields of the format. Half of the cases set one number (a type code, an index, a header, a
coefficient) to a neighbour, an end of its range, a small code, or its value plus or minus q; a quarter change one byte string; a quarter
drop, repeat, cut or extend a field. The oracle is the original verifier, so a valid result that a mutant rejects counts too.
Each seed makes ten times as many cases as we have failing vectors for the target.
Usage: python auto_fuzz.py lms|fndsa|falcon8|kbryan blind|fields [--part i/n]"""
from config import TOOLS
import csv
import os
import random
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue

import auto_mutants as A
from falcon_encoding import bits_to_bytes, compress

F, K, HERE, Q = A.F, A.K, A.HERE, 12289
WORK = Path(os.environ.get("MUTANT_BUILD", str(TOOLS / "build/auto_fuzz")))
SIZE = {"lms": 470, "fndsa": 380, "falcon8": 210, "kbryan": 470}
SEEDS = range(1, 11)
LMS = {5 + i: (32, 5 * (i + 1)) for i in range(5)} | {10 + i: (24, 5 * (i + 1)) for i in range(5)}
OTS = {i + 1: (32, p) for i, p in enumerate((265, 133, 67, 34))} | {i + 5: (24, p) for i, p in enumerate((200, 101, 51, 26))}
unhex = lambda x: bytes.fromhex(x[2:])
u32 = lambda b, i: int.from_bytes(b[i:i + 4], "big")


def lms_fields(kind, b, i, end):
    """Fields of an LMS key or signature: [is a number, bits, value]."""
    n = lambda k: [True, 32, u32(b, k)]
    if kind == "key":
        m = LMS[u32(b, i)][0]
        return [n(i), n(i + 4), [False, 0, b[i + 8:i + 24]], [False, 0, b[i + 24:i + 24 + m]]], i + 24 + m
    w, p = OTS[u32(b, i + 4)]
    t = i + 8 + w * (p + 1)
    m, h = LMS[u32(b, t)]
    return [n(i), n(i + 4), [False, 0, b[i + 8:i + 8 + w]], [False, 0, b[i + 8 + w:t]], n(t), [False, 0, b[t + 4:t + 4 + m * h]]], t + 4 + m * h


def split_lms(c):
    p, s = unhex(c["p"]), unhex(c["s"])
    if not c["hss"]:
        return dict(p=lms_fields("key", p, 0, len(p))[0], m=[[False, 0, unhex(c["m"])]], s=lms_fields("sig", s, 0, len(s))[0])
    key, sig, i = [[True, 32, u32(p, 0)]] + lms_fields("key", p, 4, len(p))[0], [[True, 32, u32(s, 0)]], 4
    for _ in range(u32(s, 0)):
        for kind in ("sig", "key"):
            f, i = lms_fields(kind, s, i, len(s))
            sig += f
    f, i = lms_fields("sig", s, i, len(s))
    assert i == len(s)
    return dict(p=key, m=[[False, 0, unhex(c["m"])]], s=sig + f)


def join(fs):
    out = b""
    for num, bits, v in fs:
        out += (v % (1 << bits)).to_bytes(bits // 8, "big") if num else v
    return out


def decompress(b, n):
    s, i, out = "".join(format(x, "08b") for x in b), 0, []
    for _ in range(n):
        j = s.index("1", i + 8)
        out.append((-1 if s[i] == "1" else 1) * (int(s[i + 1:i + 8], 2) + 128 * (j - i - 8)))
        i = j + 1
    return out, (i + 7) // 8


def number(rng, v, top, q):
    """Another value for a number of a given range. q is None for codes and indices."""
    pick = [v + 1, v - 1, 0, 1, top, top - 1, rng.randint(0, top), rng.randrange(20)] + ([v + q, v - q, q, q - 1] if q else [])
    return rng.choice([x for x in pick if 0 <= x <= top and x != v])


def string(rng, b):
    if not b:
        return b"\0"
    k = rng.randrange(4)
    i = rng.randrange(8 * len(b)) if k == 0 else 0 if k == 1 else 8 * len(b) - 1
    return bytes(len(b)) if k == 3 and any(b) else b[:i // 8] + bytes([b[i // 8] ^ 1 << i % 8]) + b[i // 8 + 1:]


def structure(rng, fs):
    """Drop, repeat, shorten or extend one field of a list whose fields are byte strings."""
    i, k = rng.randrange(len(fs)), rng.randrange(4)
    f = fs[i]
    return fs[:i] + ([], [f, f], [f[:-1]], [f + rng.choice((b"\0", b"\1"))])[k] + fs[i + 1:]


def lms_case(rng, c):
    d = split_lms(c)
    kind = rng.choice(("number", "number", "string", "structure"))
    part = rng.choice("ps") if kind != "string" else rng.choice("pms")
    fs = d[part]
    if kind == "structure":
        raw = b"".join(structure(rng, [join([f]) for f in fs]))
    else:
        f = rng.choice([f for f in fs if f[0] == (kind == "number")])
        f[2] = number(rng, f[2], 2 ** 32 - 1, None) if f[0] else string(rng, f[2])
        raw = join(fs)
    return dict(c, **{part: "0x" + raw.hex()})


def fndsa_case(rng, c):
    p, s = unhex(c["p"]), unhex(c["s"])
    n = 1 << p[0]
    v = int.from_bytes(p[1:], "big")
    h = [v >> 14 * (n - 1 - i) & 0x3FFF for i in range(n)]
    s2, used = decompress(s[41:], n)
    f = [p[:1], p[1:], c["m"], s[:1], s[1:41], s[41:41 + used], s[41 + used:]]
    f[2] = unhex(c["m"])
    kind = rng.choice(("number", "number", "string", "structure"))
    if kind == "number":
        k, i = rng.choice(("key header", "header", "key", "s2")), rng.randrange(n)
        if k == "key header":
            f[0] = bytes([number(rng, p[0], 255, None)])
        elif k == "header":
            f[3] = bytes([number(rng, s[0], 255, None)])
        elif k == "key":
            h[i] = number(rng, h[i], 0x3FFF, Q)
            f[1] = bits_to_bytes("".join(format(x, "014b") for x in h))
        else:
            s2[i] = rng.choice([x for x in (s2[i] + 1, s2[i] - 1, -s2[i], 0, 2047, -2047, 2048, rng.randint(-2047, 2047)) if x != s2[i]])
            f[5] = compress(s2)
            f[6] = f[6][:max(0, len(s) - 41 - len(f[5]))].ljust(len(s) - 41 - len(f[5]) if f[6] else 0, b"\0")
    elif kind == "string":
        i = rng.choice([i for i in (1, 2, 4, 5, 6) if f[i] or i == 2])
        f[i] = string(rng, f[i])
    else:
        a, b = rng.choice(((0, 2), (3, 7)))
        g = structure(rng, [x for x in f[a:b]])
        return dict(c, **{"p" if a == 0 else "s": "0x" + b"".join(g).hex()})
    return dict(p="0x" + (f[0] + f[1]).hex(), m="0x" + f[2].hex(), s="0x" + b"".join(f[3:]).hex())


def falcon8_case(rng, c):
    kind = rng.choice(("number", "number", "string", "structure"))
    k = rng.choice("mt") if kind == "string" else rng.choice("sh") if kind == "number" else rng.choice("tsh")
    if k in "mt":
        b = unhex(c[k])
        return dict(c, **{k: "0x" + (string(rng, b) if kind == "string" else b"".join(structure(rng, [b]))).hex()})
    w = [int(x, 16) for x in c[k]]
    i = rng.randrange(len(w))
    if kind == "number":
        j = 16 * rng.randrange(16)
        v = w[i] >> j & 0xFFFF
        w[i] += number(rng, v, 0xFFFF, Q) - v << j
    else:
        w = rng.choice((w[:i] + w[i + 1:], w[:i] + [w[i]] + w[i:], w[:-1], w + [0]))
    return dict(c, **{k: [hex(x) for x in w]})


def blind_case(rng, c, k):
    f = rng.choice([x for x in c if x != "hss" and c[x] not in ("0x", [])])
    words = isinstance(c[f], list)
    b = b"".join(int(x, 16).to_bytes(32, "big") for x in c[f]) if words else unhex(c[f])
    u = 32 if words else 1
    if k % 3 == 0:
        i = rng.randrange(8 * len(b))
        b = b[:i // 8] + bytes([b[i // 8] ^ 1 << i % 8]) + b[i // 8 + 1:]
    elif k % 3 == 1:
        b = b[:u * rng.randrange(len(b) // u)]
    else:
        b += rng.randbytes(u * rng.randint(1, 4))
    return dict(c, **{f: ["0x" + b[i:i + 32].hex() for i in range(0, len(b), 32)] if words else "0x" + b.hex()})


def encode(vals):
    """ABI encoding of a tuple of bool, bytes (0x string) and uint256[] (list of hex) values."""
    head, tail = b"", b""
    w = lambda x: int(x).to_bytes(32, "big")
    for v in vals:
        if isinstance(v, bool):
            head += w(v)
            continue
        head += w(32 * len(vals) + len(tail))
        tail += w(len(v)) + b"".join(w(int(x, 16)) for x in v) if isinstance(v, list) else w(len(b := unhex(v))) + b + bytes(-len(b) % 32)
    return head + tail


def make(name, mode):
    t = A.TARGETS[name]()
    valid = [c[3] for c in t["cases"] if c[2] and c[0] != "control"]
    order = dict(lms=("hss", "p", "m", "s"), kbryan=("hss", "p", "m", "s"), fndsa=("p", "m", "s"), falcon8=("m", "t", "s", "h"))[name]
    sig = {"hss": "bool", "s": "uint256[]", "h": "uint256[]"} if name == "falcon8" else {"hss": "bool"}
    sel = K.keccak(("run(" + ",".join(sig.get(o, "bytes") for o in order) + ")").encode())[:4]
    field = dict(lms=lms_case, kbryan=lms_case, fndsa=fndsa_case, falcon8=falcon8_case)[name]
    data = []
    for seed in SEEDS:
        rng = random.Random(f"{mode}{seed}")
        for k in range(SIZE[name]):
            c = rng.choice(valid)
            c = blind_case(rng, c, k) if mode == "blind" else field(rng, c)
            data.append(sel + encode([c[o] for o in order]))
    w = lambda x: x.to_bytes(32, "big")
    off, body = [], b""
    parts = [w(len(d)) + d + bytes(-len(d) % 32) for d in data]
    at = 32 * len(data)
    for p in parts:
        off.append(w(at))
        at += len(p)
    head = t["test"][:t["test"].index("    function test_detect()")]
    gas = re.search(r"staticcall\{gas: (\d+)\}", t["test"])[1]
    t["test"] = head + """    function test_detect() public {
        bytes[] memory c = abi.decode(vm.parseBytes(vm.readFile("test/vectors/fuzz.hex")), (bytes[]));
        bytes memory out = new bytes(c.length);
        for (uint256 i; i < c.length; ++i) {
            (bool ok, bytes memory r) = address(h).staticcall{gas: %s}(c[i]);
            out[i] = ok && r.length == 32 && abi.decode(r, (bool)) ? bytes1("1") : bytes1("0");
        }
        console2.log(string.concat("BITS ", string(out), " END"));
    }
}
""" % gas
    return t, "0x" + (w(32) + w(len(data)) + b"".join(off) + b"".join(parts)).hex(), len(data)


def main():
    name, mode = sys.argv[1:3]
    i, n = map(int, sys.argv[sys.argv.index("--part") + 1].split("/")) if "--part" in sys.argv else (0, 1)
    t, doc, count = make(name, mode)
    keep = {r["id"] for r in csv.DictReader(open(HERE / f"results/auto_{name}.csv", encoding="utf-8")) if r["status"] == "ran" and not r["failed_valid"]}
    picked = sorted((p for p in A.mutants(t) if f"{name}-{p[6]}" in keep), key=lambda p: p[6])
    assert len(picked) == len(keep)
    picked = picked[i::n]
    files, free = [t["file"], *t["extra"]], Queue()
    for w in range(A.WORKERS):
        d = WORK / f"{name}_{mode}{w}"
        shutil.copytree(t["base"], d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("out", "cache", ".git", "*.t.sol", "__pycache__", "script", "FNDSAVerifier.sol"))
        if t.get("forge_std"):
            shutil.copytree(K.FORGE_STD, d / "lib/forge-std", dirs_exist_ok=True)
        (d / "test/vectors").mkdir(parents=True, exist_ok=True)
        (d / "test/Detect.t.sol").write_text(t["test"])
        (d / "test/vectors/fuzz.hex").write_text(doc)
        free.put(d)

    def run(p):
        d = free.get()
        try:
            for f in files:
                shutil.copy(t["base"] / f, d / f)
            if p:
                (d / p[0]).write_text(p[5], encoding="utf-8")
            _, log = F.run([F.FORGE, "test", "--threads", "1", "--match-path", "test/Detect.t.sol", "--gas-limit", "100000000000000",
                            "--memory-limit", "3000000000", "-vv"], d, 400)
        finally:
            free.put(d)
        bits = re.search(r"BITS ([01]+) END", log)
        return bits[1] if bits else log[-500:]

    base = run(None)
    assert len(base) == count, base
    print(name, mode, "cases", count, "accepted by the original", base.count("1"), "mutants", len(picked), flush=True)
    assert base.count("1") * 50 < count
    out = HERE / f"results/fuzz_{name}_{mode}{f'_{i}' if n > 1 else ''}.csv"
    with open(out, "w", newline="", encoding="utf-8") as fo, ThreadPoolExecutor(A.WORKERS) as ex:
        w = csv.writer(fo)
        w.writerow(["id", "status", "accepted_by_original", "wrong"])
        for p, bits in zip(picked, ex.map(run, picked)):
            ok = len(bits) == count
            wrong = [k for k in range(count) if bits[k] != base[k]] if ok else []
            w.writerow([f"{name}-{p[6]}", "ran" if ok else "no answer", base.count("1"), " ".join(map(str, wrong[:2000]))])
            fo.flush()
            print(p[6], len(wrong) if ok else bits, flush=True)


if __name__ == "__main__":
    main()
