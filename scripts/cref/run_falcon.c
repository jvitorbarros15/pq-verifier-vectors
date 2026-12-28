/* stdin: "key msg sig" in hex, "-" for empty; stdout: 1 or 0 per line. Decoders, hash, norm: reference code. Headers, lengths and the padded
   format (the exact length with zero bytes after the body): the rules of the v1.2 specification, written here. */
#include <stdio.h>
#include <string.h>
#include "inner.h"
static size_t unhex(const char *s, unsigned char *out) {
    size_t n = 0; unsigned x;
    if (*s == '-') return 0;
    for (; s[0] && s[1]; s += 2) { sscanf(s, "%2x", &x); out[n++] = (unsigned char)x; }
    return n;
}
static int verify(const unsigned char *k, size_t kl, const unsigned char *m, size_t ml, const unsigned char *s, size_t sl) {
    static uint16_t h[1024], c[1024];
    static int16_t z[1024];
    static union { uint8_t b[4096]; uint64_t u; } tmp;
    inner_shake256_context sc;
    unsigned logn;
    size_t v;
    if (kl < 1 || (k[0] != 9 && k[0] != 10)) return 0;
    logn = k[0];
    if (kl != 1 + ((size_t)14 << logn >> 3) || Zf(modq_decode)(h, logn, k + 1, kl - 1) != kl - 1) return 0;
    if (sl < 42 || s[0] != 0x30 + logn) return 0;
    v = Zf(comp_decode)(z, logn, s + 41, sl - 41);
    if (v == 0) return 0;
    if (v != sl - 41) {
        if (sl != (logn == 9 ? 666 : 1280)) return 0;
        for (; v < sl - 41; v++) if (s[41 + v]) return 0;
    }
    Zf(to_ntt_monty)(h, logn);
    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, s + 1, 40);
    inner_shake256_inject(&sc, m, ml);
    inner_shake256_flip(&sc);
    Zf(hash_to_point_vartime)(&sc, c, logn);
    return Zf(verify_raw)(c, z, h, logn, tmp.b);
}
int main(void) {
    static char k[1 << 13], m[1 << 16], s[1 << 13];
    static unsigned char kb[1 << 12], mb[1 << 15], sb[1 << 12];
    while (scanf("%8191s %65535s %8191s", k, m, s) == 3) {
        size_t kl = unhex(k, kb), ml = unhex(m, mb), sl = unhex(s, sb);
        printf("%d\n", verify(kb, kl, mb, ml, sb, sl));
    }
    return 0;
}
