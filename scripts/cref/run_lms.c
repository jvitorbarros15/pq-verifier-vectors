/* stdin: "key msg sig" in hex, "-" for empty, one case per line; stdout: 1 or 0 per line */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "hss_verify.h"
static size_t unhex(const char *s, unsigned char *out) {
    size_t n = 0; unsigned x;
    if (*s == '-') return 0;
    for (; s[0] && s[1]; s += 2) { sscanf(s, "%2x", &x); out[n++] = (unsigned char)x; }
    return n;
}
int main(void) {
    static char k[1 << 12], m[1 << 16], s[1 << 18];
    while (scanf("%4095s %65535s %262143s", k, m, s) == 3) {
        unsigned char *kb = calloc(1, 256), *mb = malloc(strlen(m) + 1), *sb = malloc(strlen(s) + 1);
        size_t ml, sl;
        unhex(k, kb); ml = unhex(m, mb); sl = unhex(s, sb);
        printf("%d\n", hss_validate_signature(kb, mb, ml, sb, sl, 0));
        free(kb); free(mb); free(sb);
    }
    return 0;
}
