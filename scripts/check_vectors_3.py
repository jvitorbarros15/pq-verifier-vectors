"""Four more vectors: vectors/check_vectors_3.json.

Written after reading the mutants of KBryan's LMS verifier that rounds 1 and 2 miss, so they are no blind test of it. That verifier
climbs exactly h steps and takes the level count from the key, where SKALE's climbs until the node is 1 and counts from the signature.
Usage: python check_vectors_3.py
"""
import json
import random

import check_vectors as C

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


if __name__ == "__main__":
    out = vectors()
    (C.HERE / "vectors/check_vectors_3.json").write_text(json.dumps(out, indent=1))
    print(len(out), [v["check"] for v in out])
