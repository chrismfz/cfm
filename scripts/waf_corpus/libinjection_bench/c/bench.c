/* The C side of the libinjection benchmark. Same interface as rs/ and go/:
 *   bench diff FILE        one line per value: sqli fingerprint xss
 *   bench thr  FILE SECS   "sqli_ns xss_ns" per value, mean over whole passes
 *   bench lat  FILE SECS   one line per value: best sqli_ns, best xss_ns
 * FILE is corpus.py's format (u32 LE length + bytes). SECS is per detector. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "libinjection.h"

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static char **v; static size_t *len; static size_t n;
static volatile long sink;

static void load(const char *path) {
    FILE *f = fopen(path, "rb"); if (!f) { perror(path); exit(2); }
    size_t cap = 0; unsigned char h[4];
    while (fread(h, 1, 4, f) == 4) {
        size_t l = h[0] | h[1] << 8 | h[2] << 16 | (size_t)h[3] << 24;
        if (n == cap) { cap = cap ? cap * 2 : 1024; v = realloc(v, cap * sizeof *v); len = realloc(len, cap * sizeof *len); }
        v[n] = malloc(l ? l : 1); len[n] = l; /* exact size: ASan sees an over-read */
        if (fread(v[n], 1, l, f) != l) { fprintf(stderr, "short record\n"); exit(2); }
        n++;
    }
    fclose(f); if (!n) { fprintf(stderr, "empty corpus\n"); exit(2); }
}
static int run(int xss, size_t i) {
    char fp[16];
    return xss ? libinjection_xss(v[i], len[i]) : libinjection_sqli(v[i], len[i], fp);
}
static double thr(int xss, double budget) {
    for (size_t i = 0; i < n; i++) sink += run(xss, i);
    double t0 = now(), t; long passes = 0;
    do { for (size_t i = 0; i < n; i++) sink += run(xss, i); passes++; t = now() - t0; } while (t < budget);
    return t / passes / n;
}
static double *lat(int xss, double budget) {
    double *best = malloc(n * sizeof *best), t0 = now();
    for (size_t i = 0; i < n; i++) best[i] = 1e18;
    do for (size_t i = 0; i < n; i++) {
        double a = now(); sink += run(xss, i); a = now() - a; if (a < best[i]) best[i] = a;
    } while (now() - t0 < budget);
    return best;
}
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    load(argv[2]);
    double b = argc > 3 ? atof(argv[3]) * 1e9 : 2e8;
    if (!strcmp(argv[1], "diff")) {
        for (size_t i = 0; i < n; i++) {
            char fp[16] = {0};
            int s = libinjection_sqli(v[i], len[i], fp), x = libinjection_xss(v[i], len[i]);
            printf("%d %s %d\n", s, s == 1 ? fp : "-", x);
        }
    } else if (!strcmp(argv[1], "thr")) {
        double s = thr(0, b), x = thr(1, b); printf("%.2f %.2f\n", s, x);
    } else if (!strcmp(argv[1], "lat")) {
        double *s = lat(0, b), *x = lat(1, b);
        for (size_t i = 0; i < n; i++) printf("%.0f %.0f\n", s[i], x[i]);
    } else return 2;
    return 0;
}
