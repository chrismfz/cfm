/* qscan: run libinjection (SQLi + XSS) over query strings, per parameter as
 * PHP reads them (+ is a space, %XX decoded), and over the whole decoded
 * query. Input: TSV lines  host \t path \t oflag \t status \t uacls \t ip \t rawquery
 * Output (hits only): host path oflag status uacls ip mode pname fp shape kws
 * mode: v:sqli v:xss (a value), n:sqli n:xss (a name), q:sqli q:xss (whole query)
 * With -v: only v:sqli, and a 12th column, the raw query (the replay of 2026-12-22 read it;
 * it never leaves the node).
 * Last line on stderr: totals. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "libinjection.h"

static size_t urldec(const char *s, size_t n, char *out) {
    size_t j = 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '+') { out[j++] = ' '; continue; }
        if (c == '%' && i + 2 < n + 0 && isxdigit((unsigned char)s[i+1]) && isxdigit((unsigned char)s[i+2])) {
            char h[3] = { s[i+1], s[i+2], 0 };
            out[j++] = (char)strtol(h, NULL, 16); i += 2; continue;
        }
        out[j++] = c;
    }
    out[j] = 0;
    return j;
}

/* a shape: letters a, digits 9, runs collapsed, other bytes kept (non-printable -> ~), max 60 */
static void shape(const char *s, size_t n, char *out) {
    size_t j = 0; char last = 0;
    for (size_t i = 0; i < n && j < 60; i++) {
        unsigned char c = (unsigned char)s[i]; char m;
        if (isalpha(c) || c >= 0x80) m = 'a';
        else if (isdigit(c)) m = '9';
        else if (c < 0x20 || c == 0x7f || c == '\t') m = '~';
        else m = (char)c;
        if ((m == 'a' || m == '9') && m == last) continue;
        out[j++] = m; last = m;
    }
    out[j] = 0;
}

static const char *KW[] = { "union", "select", "sleep", "benchmark", "waitfor", "information_schema",
  "concat", "extractvalue", "updatexml", "or ", "and ", " or", " and", "from", "where", "order by",
  "--", "/*", "#", "'", "\"", ";", "<script", "onerror", "onload", "javascript:", "<svg", "<img",
  "alert(", "eval(", "char(", "0x", NULL };

static void kws(const char *s, size_t n, char *out) {
    char low[4096]; size_t m = n < sizeof(low) - 1 ? n : sizeof(low) - 1;
    for (size_t i = 0; i < m; i++) low[i] = (char)tolower((unsigned char)s[i]);
    low[m] = 0; out[0] = 0;
    for (int k = 0; KW[k]; k++) if (strstr(low, KW[k])) {
        if (out[0]) strcat(out, ",");
        if (strlen(out) + strlen(KW[k]) + 2 < 400) strcat(out, KW[k]);
    }
    for (char *p = out; *p; p++) if (*p == '\t') *p = ' ';
    if (!out[0]) strcpy(out, "-");
}

static void clean(char *s, size_t max) { /* a field safe for TSV, truncated */
    size_t n = strlen(s); if (n > max) s[max] = 0;
    for (char *p = s; *p; p++) if (*p == '\t' || *p == '\n' || *p == '\r' || (unsigned char)*p < 0x20) *p = '?';
}

static unsigned long lines, params, hits;
static int vonly;

static void emit(char **f, const char *mode, const char *pname, const char *fp, const char *v, size_t vn) {
    char sh[64], kw[512], pn[64];
    shape(v, vn, sh); kws(v, vn, kw);
    snprintf(pn, sizeof pn, "%s", pname); for (char *p = pn; *p; p++) *p = (char)tolower((unsigned char)*p); clean(pn, 40);
    printf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s", f[0], f[1], f[2], f[3], f[4], f[5], mode, pn[0] ? pn : "-", fp[0] ? fp : "-", sh, kw);
    if (vonly) printf("\t%s", f[6]);
    putchar('\n');
    hits++;
}

static void check(char **f, const char *kind, const char *pname, const char *v, size_t vn) {
    char fp[16] = {0};
    if (vn == 0) return;
    char mode[8];
    if (libinjection_sqli(v, vn, fp) == LIBINJECTION_RESULT_TRUE) { snprintf(mode, sizeof mode, "%s:sqli", kind); emit(f, mode, pname, fp, v, vn); }
    if (!vonly && libinjection_xss(v, vn) == LIBINJECTION_RESULT_TRUE) { snprintf(mode, sizeof mode, "%s:xss", kind); emit(f, mode, pname, "", v, vn); }
}

int main(int argc, char **argv) {
    vonly = argc > 1 && !strcmp(argv[1], "-v");
    static char line[65536], dv[65536], dn[8192], dq[65536];
    while (fgets(line, sizeof line, stdin)) {
        size_t L = strlen(line); while (L && (line[L-1] == '\n' || line[L-1] == '\r')) line[--L] = 0;
        char *f[7]; int nf = 0; char *p = line;
        while (nf < 7) { f[nf++] = p; if (nf == 7) break; char *t = strchr(p, '\t'); if (!t) break; *t = 0; p = t + 1; }
        if (nf < 7) continue;
        lines++;
        char *q = f[6]; size_t qn = strlen(q);
        /* whole query, decoded */
        if (!vonly) { size_t dql = urldec(q, qn, dq); check(f, "q", "", dq, dql); }
        /* per parameter */
        char *s = q;
        while (s && *s) {
            char *amp = strchr(s, '&'); size_t seg = amp ? (size_t)(amp - s) : strlen(s);
            char *eq = memchr(s, '=', seg);
            size_t nlen = eq ? (size_t)(eq - s) : seg;
            if (nlen >= sizeof dn) nlen = sizeof dn - 1;
            size_t dnl = urldec(s, nlen, dn);
            if (eq) { size_t vlen = seg - nlen - 1; if (vlen >= sizeof dv) vlen = sizeof dv - 1;
                      size_t dvl = urldec(eq + 1, vlen, dv); params++; check(f, "v", dn, dv, dvl); }
            if (!vonly) check(f, "n", dn, dn, dnl);
            s = amp ? amp + 1 : NULL;
        }
    }
    fprintf(stderr, "qscan lines=%lu params=%lu hits=%lu\n", lines, params, hits);
    return 0;
}
