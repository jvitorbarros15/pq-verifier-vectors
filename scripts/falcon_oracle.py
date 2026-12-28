"""Independent answers for the Falcon-512 vectors given as standard bytes (check_vectors*.json).

The decoders are transcribed from the reference C code (codec.c: modq_decode, comp_decode); the header and length rules
are those of the Falcon v1.2 specification (key header 0x00 + logn; signature header 0x30 + logn, compressed with any
length up to 666 bytes or padded to exactly 666 with zero bytes). The norm uses the same ring arithmetic as the other
checks. Prest's falcon.py decoder is run as well, to show where a lax decoder disagrees.
Usage: python falcon_oracle.py"""
from config import ROOT, TOOLS
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import falcon_mutants as F

HERE = ROOT
Q, N, BOUND, SIG = 12289, 512, 34034726, 666


def modq_decode(b):
    if len(b) != (N * 14 + 7) >> 3:
        return None
    acc = acc_len = 0
    out, it = [], iter(b)
    while len(out) < N:
        acc = (acc << 8) | next(it)
        acc_len += 8
        if acc_len >= 14:
            acc_len -= 14
            w = (acc >> acc_len) & 0x3FFF
            if w >= Q:
                return None
            out.append(w)
    return out if acc & ((1 << acc_len) - 1) == 0 else None


def comp_decode(b):
    """(coefficients, bytes used) or None."""
    acc = acc_len = v = 0
    x = []
    for _ in range(N):
        if v >= len(b):
            return None
        acc = ((acc << 8) | b[v]) & 0xFFFFFFFF
        v += 1
        bb = acc >> acc_len
        s, m = bb & 128, bb & 127
        while True:
            if acc_len == 0:
                if v >= len(b):
                    return None
                acc = ((acc << 8) | b[v]) & 0xFFFFFFFF
                v += 1
                acc_len = 8
            acc_len -= 1
            if (acc >> acc_len) & 1:
                break
            m += 128
            if m > 2047:
                return None
        if s and m == 0:
            return None
        x.append(-m if s else m)
    return (x, v) if acc & ((1 << acc_len) - 1) == 0 else None


def hash_to_point(salt, msg):
    out, stream, i = [], hashlib.shake_256(salt + msg).digest(8192), 0
    while len(out) < N:
        t = int.from_bytes(stream[i:i + 2], "big")
        i += 2
        if t < 5 * Q:
            out.append(t % Q)
    return out


def verify(pk, msg, sig):
    if len(pk) != 897 or pk[0] != 0x09:
        return False
    h = modq_decode(pk[1:])
    if h is None or not 41 < len(sig) <= SIG or sig[0] != 0x39:
        return False
    got = comp_decode(sig[41:])
    if got is None:
        return False
    s2, used = got
    rest = sig[41 + used:]
    if rest and (len(sig) != SIG or any(rest)):
        return False
    ev, inv, mul = F.ring(N)
    return F.norm([x % Q for x in s2], h, hash_to_point(sig[1:41], msg), mul) <= BOUND


def prest(pk, msg, sig):
    sys.path.insert(0, str(TOOLS / "src/falcon8/pythonref"))
    from encoding import decompress
    if len(sig) < 42:
        return False
    return decompress(sig[41:], SIG - 41, N) is not False


if __name__ == "__main__":
    b = lambda s: bytes.fromhex(s[2:])
    bad, lax = 0, []
    for f in ("check_vectors.json", "check_vectors_2.json"):
        for v in json.loads((HERE / "vectors" / f).read_text()):
            if "publicKey" not in v or not v["scheme"].startswith("Falcon"):
                continue
            pk, m, s = b(v["publicKey"]), b(v["message"]), b(v["signature"])
            got = verify(pk, m, s)
            if got != (v["expected"] == "accept"):
                bad += 1
                print("DISAGREES", f, v["check"], got)
            if v["scheme"] == "Falcon-512 encoded" and prest(pk, m, s):
                lax.append(v["check"])
    print("oracle disagreements:", bad)
    print("signatures Prest's decoder accepts among the encoded ones:", len(lax), lax)
