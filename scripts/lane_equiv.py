"""Falcon-8 lane arithmetic (ZKNOX_falcon_core8.sol, lines 192 to 196): which mutants change the result of a field?

A field enters as s = t' + 2q - x with t' in [0, 3q) and x in [0, q), so s runs over q+1 .. 5q-1; every value is tried.
A short s1 keeps s near a multiple of q, so a mutant that differs here still passes signatures whose s1 has no large coefficient."""
Q = 12289


def field(s, mul=11, plus=1, sh=15, sub=Q, guard=0x4FFF, sign=-1):
    u = s >> 12 & 15
    u = (u + plus) * mul >> 5 & 15
    L = s + 0x1800 - u * Q
    return L + sign * (((L + guard) & 0x8000) >> sh) * sub


if __name__ == "__main__":
    S = range(Q + 1, 5 * Q)
    assert all(field(s) == (s + 0x1800) % Q for s in S)
    print("original: exact on", len(S), "values; correction used on", sum(s + 0x1800 - ((((s >> 12) + 1) * 11) >> 5) * Q >= Q for s in S))
    for name, k in {"193 11 -> 12": dict(mul=12), "193 11 -> 10": dict(mul=10), "193 add -> sub": dict(plus=-1), "196 15 -> 14": dict(sh=14),
                    "196 12289 -> 12290": dict(sub=12290), "196 12289 -> 12288": dict(sub=12288), "196 sub -> add": dict(sign=1)}.items():
        bad = [s for s in S if field(s, **k) != field(s)]
        print(name, "differs on", len(bad), "values", bad[:3], bad[-1:], "at least", min((min((s + 0x1800) % Q, 1) for s in bad), default=""))
