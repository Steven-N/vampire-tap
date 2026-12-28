/* test-snappy.c: compares port/snappy.c with the shipped libsnappy, whose path is the argument. cc -I<dir of snappy-c.h> -DP='"./snappy.c"' */
#include P
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static uint32_t seed = 7; static uint32_t rnd(void) { seed = seed * 1103515245u + 12345u; return seed >> 8; }
int main(int ac, char **av) { void *h = dlopen(av[1], RTLD_NOW); if (!h) { puts(dlerror()); return 1; }
  snappy_status (*comp)(const char *, size_t, char *, size_t *) = dlsym(h, "snappy_compress"), (*un)(const char *, size_t, char *, size_t *) = dlsym(h, "snappy_uncompress"), (*ul)(const char *, size_t, size_t *) = dlsym(h, "snappy_uncompressed_length"), (*va)(const char *, size_t) = dlsym(h, "snappy_validate_compressed_buffer");
  static char in[300000], c[400000], a[400000], b[400000]; long good = 0, bad = 0, inv = 0;
  for (int t = 0; t < 60000; t++) { size_t n = t % 500 == 0 ? rnd() % sizeof in : rnd() % 3000; int m = 1 + rnd() % 250; for (size_t i = 0; i < n; i++) in[i] = i > 20 && rnd() % 8 ? in[i - 1 - rnd() % 20] : rnd() % m; size_t cl = sizeof c; comp(in, n, c, &cl);
    int hurt = t % 3; for (int k = 0; k < hurt; k++) c[rnd() % (cl < 40 || rnd() % 2 ? cl : 40)] = rnd(); if (t % 7 == 0) cl = rnd() % (cl + 1);
    size_t l1 = 0, l2 = 0; int r1 = ul(c, cl, &l1), r2 = snappy_uncompressed_length(c, cl, &l2); if (r1 != r2 || l1 != l2) { bad++; continue; } if (r1 || l1 > sizeof a) { inv++; continue; }
    r1 = un(c, cl, a, &l1); r2 = snappy_uncompress(c, cl, b, &l2); if (r1 != r2 || l1 != l2 || (r1 == 0 && memcmp(a, b, l1)) || va(c, cl) != snappy_validate_compressed_buffer(c, cl) || (!hurt && t % 7 && (l1 != n || memcmp(b, in, n)))) bad++; if (r1) inv++; else good++; }
  printf("%ld read, %ld refused by both, %ld differ\n", good, inv, bad); return bad != 0; }
