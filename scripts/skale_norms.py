"""Norms of SKALE's failing Falcon-512 vectors that reach falcon8, as fractions of the bound. Usage: python skale_norms.py"""
import json

import falcon_mutants as F
import skale_falcon_vectors as S
from falcon_signer import hash_to_point

BOUND, Q = 34034726, F.Q
mul = F.ring(512)[2]
cen = lambda v: [x - Q if x > Q // 2 else x for x in v]
rows = []
for v in json.loads(S.SRC.read_text())["vectors"]:
    if v["logn"] != 9 or v["valid"]:
        continue
    pk, sig, msg = (bytes.fromhex(v[k][2:]) for k in ("pk", "sig", "msg"))
    s2, h = S.decode_sig(sig) if sig else None, S.decode_key(pk) if pk else None
    if s2 is None or h is None:
        continue
    n2 = sum(x * x for x in cen(s2))
    total = F.norm(s2, h, hash_to_point(512, sig[1:41], msg), mul)
    rows.append((n2 / BOUND, (total - n2) / BOUND, total % 2 ** 32 / BOUND))
print(len(rows), "vectors; s2 half at most %.2f, s1 half at least %.2f, norm mod 2^32 at least %.2f times the bound" % (max(r[0] for r in rows), min(r[1] for r in rows), min(r[2] for r in rows)))
