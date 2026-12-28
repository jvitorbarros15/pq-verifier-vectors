"""Second round of vectors: vectors/check_vectors_2.json.

Written after reading the mechanical mutants that check_vectors.json does not catch, so it is aimed at them; each entry
is a branch of the standard that the first list missed. Keys are made here and none needs a signing key.
Usage: python check_vectors_2.py
"""
import hashlib
import json
import random

import numpy as np

import check_vectors as C
from census_falcon_others import words
from falcon_encoding import bits_to_bytes, compress
from falcon_signer import hash_to_point, onchain_key

L, Q, BOUND, F, hx, u32 = C.L, C.Q, C.BOUND, C.F, C.hx, C.u32


def lms_vectors():
    rng = random.Random(60)
    msg = b"pay the owner".ljust(200, b".")
    out = []

    def add(check, pub, sig):
        assert not L.lms_verify(msg, sig, pub), check
        out.append(dict(scheme="LMS", check=check, expected="reject", publicKey=hx(pub), message=hx(msg), signature=hx(sig)))

    for k in range(1, 9):
        p, s = C.key(5 if k < 5 else 10, k, 9, msg, rng)
        add(f"one-time type 0 laid out as type {k}", p[:4] + u32(0) + p[8:], s[:4] + u32(0) + s[8:])
    p, s = C.key(10, 8, 9, msg, rng)
    add("one-time type 9 laid out as type 8", p[:4] + u32(9) + p[8:], s[:4] + u32(9) + s[8:])
    for t, shape in ((4, (32, 0)), (15, (24, 30))):
        L.LMS[t] = shape
        made = C.key(t, 4 if shape[0] == 32 else 8, 0, msg, rng)
        del L.LMS[t]
        add(f"tree type {t} laid out with height {shape[1]}", *made)
    p, s = C.key(5, 3, 9, msg, rng)
    add("one-time type above the key's", p, s[:4] + u32(4) + s[8:])
    p, s = C.key(6, 4, 9, msg, rng)
    at = 8 + 32 * 35
    add("tree type below the key's", p, s[:at] + u32(5) + s[at + 4:])
    add("32-byte one-time hash in a 24-byte tree", *C.key(10, 4, 9, msg, rng))
    return out


def shake_samples(salt, msg):
    b = hashlib.shake_256(salt + msg).digest(4000)
    return [int.from_bytes(b[i:i + 2], "big") for i in range(0, 4000, 2)]


samples = shake_samples


def sampled(salt, msg, limit):
    """HashToPoint with another sample limit, and the largest sample kept."""
    t = [x for x in samples(salt, msg) if x < limit][:512]
    return [x % Q for x in t], max(t)


def falcon_vectors(msg=b"pay the owner".ljust(200, b".")):
    rng = random.Random(70)
    g = lambda sd: [round(rng.gauss(0, sd)) for _ in range(512)]
    ev, inv = C.ev, C.inv

    def make(s1=None, s2=None, m=msg, top=None):
        """top: the largest sample that HashToPoint must keep (5q means a hash that keeps one sample too many)."""
        while True:
            b = s2() if s2 else g(150)
            a = s1(b) if s1 else g(165)
            e2 = ev @ (np.array(b) % Q) % Q
            if a is None or (e2 == 0).any() or not (s1 or sum(x * x for x in a + b) < BOUND):
                continue
            salt = rng.randbytes(40)
            c, seen = sampled(salt, m, 5 * Q + 1 if top == 5 * Q else 5 * Q)
            if top is None:
                assert c == list(hash_to_point(512, salt, m))
            elif seen != top:
                continue
            h = inv @ ((ev @ ((np.array(c) - np.array(a)) % Q) % Q) * np.array([pow(int(x), -1, Q) for x in e2]) % Q) % Q
            return dict(m=m, t=salt, s=b, h=[int(x) for x in h])

    def until(ok, **k):
        while True:
            c = make(**k)
            if ok(c):
                return c

    pkb = lambda h, head=b"\x09": head + bits_to_bytes("".join(format(x, "014b") for x in h))
    bits = lambda s: "".join(("1" if x < 0 else "0") + format(abs(x) % 128, "07b") + "0" * (abs(x) // 128) + "1" for x in s)
    pack = lambda b: bits_to_bytes(b + "0" * (-len(b) % 8))
    pad = lambda b: b + bytes(666 - len(b))
    sig = lambda c: b"\x39" + c["t"] + compress(c["s"])
    kw = lambda h: [int.from_bytes(onchain_key(h)[i:i + 32], "big") for i in range(0, 1024, 32)]
    out = []

    def common(name, c, want):
        got = F.norm([x % Q for x in c["s"]], c["h"], hash_to_point(512, c["t"], c["m"]), C.mul) <= BOUND
        assert got == want, name
        out.append(dict(scheme="Falcon-512", check=name, expected="accept" if want else "reject", message=hx(c["m"]), salt=hx(c["t"]),
                        s2=[hex(w) for w in words([x % Q for x in c["s"]])], h=c["h"], ntth=[hex(w) for w in kw(c["h"])],
                        publicKey=hx(pkb(c["h"])), signature=hx(pad(sig(c)))))

    def wide():
        a = [rng.randint(-5000, 5000) for _ in range(512)]
        rest = 2 ** 32 + 5_000_000 - sum(x * x for x in a[:-4])
        return C.exact(2 ** 32 + 5_000_000, a) if 400 < rest < 9e7 else None

    common("accept: a sample of 5q - 1", make(top=5 * Q - 1), True)
    common("a sample of 5q kept", make(top=5 * Q), False)
    common("norm just above 2^32", make(s1=lambda b: wide()), False)
    common("accept: empty message", make(m=b""), True)
    for n, what in ((95, "one byte short of a hash block"), (96, "exactly one hash block")):
        common(f"accept: salt and message {what}", make(m=msg[:n]), True)

    for x in (5800, -5800):
        common(f"accept: one coefficient of s1 is {x}", make(s1=lambda b, x=x: [x] + g(15)[1:], s2=lambda: g(15)), True)
        for total, want, what in ((BOUND, True, "accept: norm on the bound"), (BOUND + 1, False, "norm one above the bound")):
            sd = (0.8 * (total - x * x) / 1023) ** .5

            def s1(b, x=x, total=total, sd=sd):
                base, room = [x] + g(sd)[1:], total - sum(y * y for y in b)
                return C.exact(room, base) if room - sum(y * y for y in base[:-4]) > 400 else None
            common(f"{what}, one coefficient of s1 is {x}", make(s1=s1, s2=lambda sd=sd: g(sd)), want)

    def enc(name, pk, c, body):
        out.append(dict(scheme="Falcon-512 encoded", check=name, expected="reject", message=hx(c["m"]), publicKey=hx(pk), signature=hx(body)))

    c = make()
    enc("key header 8", pkb(c["h"], b"\x08"), c, pad(sig(c)))
    enc("second padding byte not zero", pkb(c["h"]), c, pad(sig(c) + b"\0\1"))
    c = until(lambda c: c["h"][-1] % 256 == 0)
    enc("key one byte shorter, the byte was zero", pkb(c["h"])[:-1], c, pad(sig(c)))
    c = until(lambda c: 0 in c["h"])
    i = c["h"].index(0)
    enc("key coefficient of q", pkb(c["h"][:i] + [Q] + c["h"][i + 1:]), c, pad(sig(c)))
    c = make(s2=lambda: g(150)[:472] + [0] * 40)
    enc("signature ends before the last coefficients, which are zero", pkb(c["h"]), c, b"\x39" + c["t"] + pack(bits(c["s"][:472])))
    c = until(lambda c: len(bits(c["s"])) % 8 == 1)
    enc("signature cut before the closing bit of the last coefficient", pkb(c["h"]), c, b"\x39" + c["t"] + pack(bits(c["s"])[:-1]))
    c = make(s1=lambda b: g(140), s2=lambda: [2048] + g(130)[1:])
    enc("coefficient of 2048 without its closing bit", pkb(c["h"]), c, pad(b"\x39" + c["t"] + pack("0" * 24 + bits(c["s"][1:]))))

    def packed(name, c, s2, t, m):
        out.append(dict(scheme="Falcon-512 packed", check=name, expected="reject", message=hx(m), salt=hx(t), s2=[hex(x) for x in s2], ntth=[hex(x) for x in kw(c["h"])]))

    c = make()
    packed("message byte moved to the salt", c, words([x % Q for x in c["s"]]), c["t"] + c["m"][:1], c["m"][1:])
    probe = [words([0] * i + [32] + [0] * (511 - i)) for i in range(496, 512)]
    at = next(496 + i for i, w in enumerate(probe) if w[31] == 32)
    c = make(s2=lambda: g(150)[:496] + [32 * (i == at) for i in range(496, 512)])
    w = words([x % Q for x in c["s"]])
    assert w[31] == 32
    packed("31 words of s2, the next calldata word completes it", c, w[:31], c["t"], c["m"])
    return out


if __name__ == "__main__":
    out = lms_vectors() + falcon_vectors()
    (C.HERE / "vectors/check_vectors_2.json").write_text(json.dumps(out, indent=1))
    from collections import Counter
    print(Counter((v["scheme"], v["expected"]) for v in out), len(out))
