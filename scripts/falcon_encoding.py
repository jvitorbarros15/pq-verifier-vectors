def bits_to_bytes(u):
    u += "0" * (-len(u) % 8)
    return bytes(int(u[i:i + 8], 2) for i in range(0, len(u), 8))


def compress(coeffs):
    return bits_to_bytes("".join(("1" if c < 0 else "0") + format(abs(c) & 127, "07b") + "0" * (abs(c) >> 7) + "1"
                                 for c in coeffs))
