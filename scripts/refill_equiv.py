"""The edit shl(8, acc) -> shl(9, acc) in FNDSA.sol line 134, the refill inside the unary loop, changes nothing.

After the refill accLen = 8. Until the next byte is read the code looks at bits 0 to 7 of acc only; the next byte then
moves those bits up by 8 and the mask 0xffff drops the rest. So acc matters only through its low byte. This checks, for
every 16-bit acc and every byte: the low byte after the refill, and the whole acc after the next read, are the same.
It then runs the whole decoder with both shifts on random and damaged encodings. Usage: python refill_equiv.py"""
import random

import numpy as np


def decompress(b, n, k):
    acc = acc_len = v = 0
    out = []
    for _ in range(n):
        if v >= len(b):
            return None
        acc = (acc << 8 | b[v]) & 0xFFFF
        v += 1
        x = acc >> acc_len & 0xFF
        s, m = x & 128, x & 127
        while True:
            if acc_len == 0:
                if v >= len(b):
                    return None
                acc = (acc << k | b[v]) & 0xFFFF
                v += 1
                acc_len = 8
            acc_len -= 1
            if acc >> acc_len & 1:
                break
            m += 128
            if m > 2047:
                return None
        if s and m == 0:
            return None
        out.append(-m if s else m)
    if acc & (1 << acc_len) - 1:
        return None
    return out, v


acc = np.arange(1 << 16, dtype=np.int64)
for x in range(256):
    a, b = (acc << 8 | x) & 0xFFFF, (acc << 9 | x) & 0xFFFF
    assert ((a & 0xFF) == (b & 0xFF)).all()
    assert (((a << 8) & 0xFFFF) == ((b << 8) & 0xFFFF)).all()
print("every acc and byte:", (1 << 16) * 256, "cases, same low byte and same next acc")

rng, same, accepted = random.Random(134), 0, 0
for _ in range(100000):
    n = 16
    s = "".join(("1" if x < 0 else "0") + format(abs(x) % 128, "07b") + "0" * (abs(x) // 128) + "1" for x in (round(rng.gauss(0, 400)) for _ in range(n)))
    s += "0" * (-len(s) % 8)
    b = bytearray(int(s, 2).to_bytes(len(s) // 8, "big"))
    if rng.random() < .5:
        b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
    r = decompress(b, n, 8)
    assert r == decompress(b, n, 9)
    same += 1
    accepted += r is not None
assert any(decompress(bytes([rng.randrange(256) for _ in range(40)]), 16, 8) != decompress(bytes([rng.randrange(256) for _ in range(40)]), 16, 7) for _ in range(50))
print("whole decoder:", same, "encodings, same answer;", accepted, "accepted")
