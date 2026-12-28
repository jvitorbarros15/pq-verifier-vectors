"""One vector per check of the standard: vectors/check_vectors.json.

The list of checks comes from RFC 8554 (Algorithms 4b, 6a, Section 6.3), SP 800-208 (n = m) and the Falcon v1.2
specification with its reference decoder, not from the mutants. It was written after the first mechanical run on LMS
(deleted guards) had been seen. Every key is made here; a vector fixes the public key freely, so it can place a norm
exactly on the bound without a secret. Each vector names the check, and a reference in Python confirms the answer.
Usage: python check_vectors.py
"""
from config import ROOT
import json
import random
from pathlib import Path

import numpy as np

import falcon_mutants as F
import lms_mutants as M
from census_falcon_others import words
from falcon_encoding import bits_to_bytes, compress
from falcon_signer import _words, hash_to_point, onchain_key

HERE = ROOT
L, Q, BOUND = M.L, F.Q, 34034726
hx = lambda b: "0x" + bytes(b).hex()
u32 = L.u32str


def flip(b, i, x=1):
    b = bytearray(b)
    b[i] ^= x
    return bytes(b)


# ── LMS and HSS ──

def key(lmstype, otstype, q, msg, rng, last_zero=False, extra=0):
    """Synthetic key and signature. last_zero: the path and the root end in a zero byte. extra: climb steps past h, over zeros."""
    n, _, p, _ = L.LMOTS[otstype]
    m, h = L.LMS[lmstype]
    while True:
        I = rng.randbytes(16)
        x, K = L.lmots_keygen(otstype, I, q, rng.randbytes(32))
        ots = L.lmots_sign(otstype, I, q, x, msg, rng.randbytes(n))
        path = [rng.randbytes(m) for _ in range(h)]
        if last_zero:
            path[-1] = path[-1][:-1] + b"\0"
        for _ in range(4000 if last_zero else 1):
            root = L.lms_root_from(I, q, h, m, (K + bytes(32))[:max(n, m)][:m] if n != m else K, path + [bytes(m)] * extra)
            if not last_zero or root[-1] == 0:
                sig = u32(q) + ots + u32(lmstype) + b"".join(path)
                return u32(lmstype) + u32(otstype) + I + root, sig
            path[0] = rng.randbytes(m)


def chain(levels, msg, rng, lmstype=5, otstype=4):
    """A complete HSS chain: (list of public keys, list of signatures), one leaf used per level."""
    seeds = [random.Random(rng.random()) for _ in range(levels)]
    pubs, sigs, body = [], [], msg
    for r in reversed(seeds):
        p, s = key(lmstype, otstype, r.randrange(32), body, r)
        pubs.insert(0, p)
        sigs.insert(0, s)
        body = p
    return pubs, sigs


hss_sig = lambda pubs, sigs, n=None: u32(len(sigs) - 1 if n is None else n) + b"".join(s + p for s, p in zip(sigs, pubs[1:])) + sigs[-1]


def lms_vectors():
    rng = random.Random(6)
    msg = b"pay the owner".ljust(200, b".")
    pub, sig = key(5, 4, 9, msg, rng)
    ots = 4 + 32 * 35
    z_pub, z_sig = key(5, 4, 9, msg, rng, last_zero=True)
    over_pub, over_sig = key(5, 4, 32, msg, rng, extra=1)
    edge = key(5, 4, 31, msg, rng)
    mix_pub, mix_sig = key(5, 8, 9, msg, rng)
    p3, s3 = chain(3, msg, rng)
    p2, s2 = chain(2, msg, rng)
    p8, s8 = chain(8, msg, rng)
    p9, s9 = chain(9, msg, rng)
    bad_mid = [s3[0], flip(s3[1], -1), s3[2]]
    v = [
        ("message, first byte", 0, pub, flip(msg, 0), sig),
        ("message, last byte of a long one", 0, pub, flip(msg, -1), sig),
        ("root, first byte", 0, flip(pub, 24), msg, sig),
        ("root, last byte", 0, flip(pub, -1), msg, sig),
        ("key identifier I", 0, flip(pub, 8), msg, sig),
        ("randomizer C", 0, pub, msg, flip(sig, 8)),
        ("first chain value", 0, pub, msg, flip(sig, 40)),
        ("last chain value", 0, pub, msg, flip(sig, 8 + 32 * 35 - 1)),
        ("first path node", 0, pub, msg, flip(sig, 8 + 32 * 35 + 4)),
        ("last path node", 0, pub, msg, flip(sig, -1)),
        ("leaf number changed, in range", 0, pub, msg, flip(sig, 3)),
        ("leaf number 2^h", 0, over_pub, msg, over_sig),
        ("one-time type differs from the key's", 0, pub, msg, sig[:4] + u32(3) + sig[8:]),
        ("tree type differs from the key's", 0, pub, msg, sig[:4 + ots] + u32(6) + sig[8 + ots:]),
        ("24-byte one-time hash in a 32-byte tree", 0, mix_pub, msg, mix_sig),
        ("unknown one-time type", 0, pub[:4] + u32(9) + pub[8:], msg, sig[:4] + u32(9) + sig[8:]),
        ("unknown tree type", 0, u32(4) + pub[4:], msg, sig[:4 + ots] + u32(4) + sig[8 + ots:]),
        ("signature one byte longer", 0, pub, msg, sig + b"\0"),
        ("signature one byte shorter, the byte was zero", 0, z_pub, msg, z_sig[:-1]),
        ("public key one byte longer", 0, pub + b"\0", msg, sig),
        ("public key one byte shorter, the byte was zero", 0, z_pub[:-1], msg, z_sig),
        ("empty signature", 0, pub, msg, b""),
        ("empty public key", 0, b"", msg, sig),
        ("HSS, upper signature broken", 1, u32(2) + p2[0], msg, hss_sig(p2, [flip(s2[0], -1), s2[1]])),
        ("HSS, middle signature broken", 1, u32(3) + p3[0], msg, hss_sig(p3, bad_mid)),
        ("HSS, last signature broken", 1, u32(2) + p2[0], msg, hss_sig(p2, [s2[0], flip(s2[1], -1)])),
        ("HSS, fewer levels than the key says", 1, u32(3) + p2[0], msg, hss_sig(p2, s2)),
        ("HSS, more levels than the key says", 1, u32(2) + p3[0], msg, hss_sig(p3, s3)),
        ("HSS, nine levels", 1, u32(9) + p9[0], msg, hss_sig(p9, s9)),
        ("HSS, zero levels", 1, u32(0) + pub, msg, u32(0xFFFFFFFF) + sig),
        ("HSS, signature one byte longer", 1, u32(2) + p2[0], msg, hss_sig(p2, s2) + b"\0"),
        ("HSS, public key one byte longer", 1, u32(2) + p2[0] + b"\0", msg, hss_sig(p2, s2)),
        ("HSS, cut after the upper signature", 1, u32(2) + p2[0], msg, u32(1) + s2[0]),
        ("accept: last leaf", 0, edge[0], msg, edge[1]),
        ("accept: HSS, eight levels", 1, u32(8) + p8[0], msg, hss_sig(p8, s8)),
    ]
    out = []
    for name, hss, p, m, s in v:
        want = name.startswith("accept")
        assert (L.hss_verify if hss else L.lms_verify)(m, s, p) == want, name
        out.append(dict(scheme="HSS" if hss else "LMS", check=name, expected="accept" if want else "reject", publicKey=hx(p), message=hx(m), signature=hx(s)))
    return out


# ── Falcon-512 ──

ev, inv, mul = F.ring(512)


def exact(total, base):
    """base with its last four entries replaced so that the squared norm is exactly total."""
    v = list(base[:-4])
    rest = total - sum(x * x for x in v)
    for a in range(int(rest ** .5 / 2), 0, -1):
        for b in range(a, 0, -1):
            r = rest - a * a - b * b
            for c in range(int((r / 2) ** .5), int((r / 2) ** .5) + 40):
                d = int(max(0, r - c * c) ** .5)
                if c * c + d * d == r:
                    return v + [a, b, c, d]


def chosen(msg, rng, s1, s2):
    """A salt and the public key h with s1 + s2 h = HashToPoint(salt, msg)."""
    e2 = ev @ (np.array(s2) % Q) % Q
    if (e2 == 0).any():
        return None
    salt = rng.randbytes(40)
    c = np.array(hash_to_point(512, salt, msg))
    h = inv @ ((ev @ ((c - np.array(s1)) % Q) % Q) * np.array([pow(int(x), -1, Q) for x in e2]) % Q) % Q
    assert F.norm([x % Q for x in s2], h, c, mul) == sum(x * x for x in s1) + sum(x * x for x in s2)
    return salt, [int(x) for x in h]


def falcon_vectors(msg=b"pay the owner".ljust(200, b".")):
    rng = random.Random(7)
    g = lambda sd, n=512: [round(rng.gauss(0, sd)) for _ in range(n)]

    def make(total=None, edit=lambda s: s, sd1=165, sd2=150, s1=None):
        while True:
            s2 = edit(g(sd2))
            a = g(sd1) if s1 is None else s1
            if total is not None:
                room = total - sum(x * x for x in s2)
                a = exact(room, a) if room - sum(x * x for x in a[:-4]) > 400 else None
            got = a and chosen(msg, rng, a, s2)
            if got and (total is not None or s1 is not None or sum(x * x for x in a + s2) < BOUND):
                return dict(m=msg, t=got[0], s=s2, h=got[1])

    ok = make(edit=lambda s: [0] + s[1:])
    first = lambda x: lambda s: [x] + s[1:]
    big = lambda s: [1400] * 20 + [max(-60, min(60, x)) for x in s[20:]]
    low = lambda s: [x if x else 1 for x in s]
    sig = lambda c, s=None: b"\x39" + c["t"] + compress(c["s"] if s is None else s)
    pad = lambda b: b + bytes(666 - len(b))
    pkb = lambda h: b"\x09" + bits_to_bytes("".join(format(x, "014b") for x in h))
    out = []

    def common(name, c, want=False, **k):
        c = {**c, **k}
        got = F.norm([x % Q for x in c["s"]], c["h"], hash_to_point(512, c["t"], c["m"]), mul) <= BOUND
        assert got == want, name
        body = sig(c)
        assert len(body) <= 666, (name, len(body))
        out.append(dict(scheme="Falcon-512", check=name, expected="accept" if want else "reject", message=hx(c["m"]), salt=hx(c["t"]),
                        s2=[hex(w) for w in words([x % Q for x in c["s"]])], h=[int(x) for x in c["h"]],
                        ntth=[hex(int.from_bytes(onchain_key(c["h"])[i:i + 32], "big")) for i in range(0, 1024, 32)],
                        publicKey=hx(pkb(c["h"])), signature=hx(pad(body))))

    common("message, first byte", ok, m=flip(msg, 0))
    common("message, last byte of a long one", ok, m=flip(msg, -1))
    common("salt, first byte", ok, t=flip(ok["t"], 0))
    common("salt, last byte", ok, t=flip(ok["t"], -1))
    common("s2, one coefficient", ok, s=ok["s"][:7] + [ok["s"][7] + 1] + ok["s"][8:])
    common("public key, one coefficient", ok, h=[(ok["h"][0] + 1) % Q] + ok["h"][1:])
    common("norm one above the bound", make(BOUND + 1))
    common("norm twice the bound", make(2 * BOUND, sd1=230))
    common("only the s2 half is too long", make(edit=big, s1=[0] * 512))
    common("only the s1 half is too long", make(BOUND + 40000000, edit=lambda s: [max(-60, min(60, x)) for x in s], sd1=370))
    common("accept: norm on the bound", make(BOUND), True)
    common("accept: largest coefficient, 2047", make(edit=first(2047), sd1=150, sd2=130), True)

    def enc(name, pk, m, s):
        out.append(dict(scheme="Falcon-512 encoded", check=name, expected="reject", message=hx(m), publicKey=hx(pk), signature=hx(s)))

    good, pk = sig(ok), pkb(ok["h"])
    over = make(edit=first(2048), sd1=150, sd2=130)
    bits = lambda s: "".join(("1" if x < 0 else "0") + format(abs(x) % 128, "07b") + "0" * (abs(x) // 128) + "1" for x in s)
    raw = lambda c: b"\x39" + c["t"] + bits_to_bytes(bits(c["s"]) + "0" * (-len(bits(c["s"])) % 8))
    assert raw(ok) == good
    odd = make(edit=low)
    while len(bits(odd["s"])) % 8 == 0:
        odd = make(edit=low)
    small = make(edit=low)
    while min(small["h"]) >= 16384 - Q:
        small = make(edit=low)
    i = small["h"].index(min(small["h"]))
    enc("coefficient written as minus zero", pk, msg, pad(flip(good, 41, 0x80)))
    enc("coefficient of 2048", pkb(over["h"]), msg, pad(raw(over)))
    enc("unused bit of the last byte set", pkb(odd["h"]), msg, pad(flip(raw(odd), -1)))
    enc("last padding byte not zero", pk, msg, flip(pad(good), -1))
    enc("first padding byte not zero", pk, msg, pad(good + b"\1"))
    enc("padded one byte too long", pk, msg, pad(good) + b"\0")
    enc("padded one byte too short", pk, msg, pad(good)[:-1])
    enc("signature cut by one byte", pk, msg, good[:-1])
    enc("signature header for degree 1024", pk, msg, b"\x3a" + pad(good)[1:])
    enc("signature header without the format bits", pk, msg, b"\x09" + pad(good)[1:])
    enc("key header for degree 1024", b"\x0a" + pk[1:], msg, pad(good))
    enc("key header with format bits", b"\x39" + pk[1:], msg, pad(good))
    enc("key coefficient of h + q", pkb(small["h"][:i] + [small["h"][i] + Q] + small["h"][i + 1:]), msg, pad(sig(small)))
    enc("key one byte longer", pk + b"\0", msg, pad(good))
    enc("key one byte shorter", pk[:-1], msg, pad(good))
    enc("empty signature", pk, msg, b"")
    enc("empty key", b"", msg, pad(good))

    w2 = words([x % Q for x in ok["s"]])
    wk = [int.from_bytes(onchain_key(ok["h"])[i:i + 32], "big") for i in range(0, 1024, 32)]
    plus = lambda w: next((w[:i] + [x + (Q << 16 * k)] + w[i + 1:] for i, x in enumerate(w) for k in range(16) if (x >> 16 * k & 0xFFFF) < 1000))
    for name, a, b, t in (("s2 field written as x + q", plus(w2), wk, ok["t"]), ("key field written as x + q", w2, plus(wk), ok["t"]),
                          ("33 words of s2", w2 + [0], wk, ok["t"]), ("33 words of key", w2, wk + [0], ok["t"]),
                          ("salt byte moved to the message", w2, wk, ok["t"][:39])):
        out.append(dict(scheme="Falcon-512 packed", check=name, expected="reject", message=hx(ok["t"][len(t):] + msg), salt=hx(t),
                        s2=[hex(x) for x in a], ntth=[hex(x) for x in b]))
    return out


if __name__ == "__main__":
    out = lms_vectors() + falcon_vectors()
    (HERE / "vectors/check_vectors.json").write_text(json.dumps(out, indent=1))
    from collections import Counter
    print(Counter((v["scheme"], v["expected"]) for v in out), len(out))
