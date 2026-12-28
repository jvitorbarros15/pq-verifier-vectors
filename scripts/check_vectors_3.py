"""Ten more vectors: vectors/check_vectors_3.json, four for LMS and HSS and six for Falcon-1024.

Written after reading the mutants of KBryan's LMS verifier that rounds 1 and 2 miss, so they are no blind test of it. That verifier
climbs exactly h steps and takes the level count from the key, where SKALE's climbs until the node is 1 and counts from the signature.
The Falcon-1024 ones are aimed at mutants of SKALE's library that change only that parameter set or a coefficient of s1 at the edge of its range.
Usage: python check_vectors_3.py
"""
import json
import random

import numpy as np

import check_vectors as C
from falcon_encoding import bits_to_bytes, compress
from falcon_signer import hash_to_point

L, u32 = C.L, C.u32


def h_steps(I, q, h, m, Kc, path):
    """The climb of a verifier that counts h steps, whatever the node number."""
    node = 2 ** h + q
    tmp = L.H(m, I + u32(node) + L.u16str(L.D_LEAF) + Kc)
    for x in path:
        tmp = L.H(m, I + u32(node // 2) + L.u16str(L.D_INTR) + (x + tmp if node % 2 else tmp + x))
        node //= 2
    return tmp


def vectors():
    rng, msg = random.Random(8), b"pay the owner".ljust(200, b".")
    p2, s2 = C.chain(2, msg, rng)
    climb, L.lms_root_from = L.lms_root_from, h_steps
    over = C.key(5, 4, 32, msg, rng)
    L.lms_root_from = climb
    true, L.LMS[10] = L.LMS[10], (32, 30)
    tall = C.key(10, 4, 9, msg, rng)
    L.LMS[10] = true
    v = [("leaf number 2^h, path of h nodes", 0, *over), ("24-byte tree type laid out with 32-byte nodes and height 30", 0, *tall),
         ("HSS, level count in the signature one lower", 1, u32(2) + p2[0], C.hss_sig(p2, s2, 0)),
         ("HSS, level count in the signature one higher", 1, u32(2) + p2[0], C.hss_sig(p2, s2, 2))]
    assert L.hss_verify(msg, C.hss_sig(p2, s2), u32(2) + p2[0])
    for name, hss, p, s in v:
        assert not (L.hss_verify if hss else L.lms_verify)(msg, s, p), name
    return [dict(scheme="HSS" if hss else "LMS", check=name, expected="reject", publicKey=C.hx(p), message=C.hx(msg), signature=C.hx(s)) for name, hss, p, s in v]


def falcon1024(msg=b"pay the owner".ljust(200, b".")):
    """Falcon-1024 vectors in the padded standard encoding, under keys solved from s1 + s2 h = c."""
    N, Q, BOUND = 1024, C.Q, 70265242
    rng, (ev, inv, mul) = random.Random(9), C.F.ring(N)
    out = []

    def add(check, total, edge=None, head=10):
        sd = (0.9 * (total - (edge or 0) ** 2) / 2047) ** .5
        while True:
            s2, s1 = [round(rng.gauss(0, sd)) for _ in range(N)], [round(rng.gauss(0, sd)) for _ in range(N)]
            s1[0] = s1[0] if edge is None else edge
            room = total - sum(x * x for x in s2)
            e2 = ev @ (np.array(s2) % Q) % Q
            s1 = C.exact(room, s1) if room - sum(x * x for x in s1[:-4]) > 400 and e2.all() else None
            body = compress(s2)
            if s1 and max(map(abs, s2)) < 2048 and len(body) <= 1239:
                break
        salt = rng.randbytes(40)
        c = np.array(hash_to_point(N, salt, msg))
        h = inv @ ((ev @ ((c - np.array(s1)) % Q) % Q) * np.array([pow(int(x), -1, Q) for x in e2]) % Q) % Q
        norm = C.F.norm([x % Q for x in s2], h, c, mul)
        assert norm == total
        want = norm <= BOUND and head == 10
        assert want == check.startswith("accept")
        out.append(dict(scheme="Falcon-1024 encoded", check=check, expected="accept" if want else "reject", message=C.hx(msg),
                        publicKey=C.hx(bytes([head]) + bits_to_bytes("".join(format(int(x), "014b") for x in h))),
                        signature=C.hx((b"\x3a" + salt + body).ljust(1280, b"\0"))))

    add("accept: Falcon-1024, norm on the bound", BOUND)
    add("Falcon-1024, norm one above the bound", BOUND + 1)
    for x in (6144, -6144):
        add(f"accept: Falcon-1024, norm on the bound, one coefficient of s1 is {x}", BOUND, x)
    for b in (8, 11):
        add(f"Falcon-1024 key with header {b}", 60_000_000, head=b)
    return out


if __name__ == "__main__":
    out = vectors() + falcon1024()
    (C.HERE / "vectors/check_vectors_3.json").write_text(json.dumps(out, indent=1))
    print(len(out), [v["check"] for v in out])
