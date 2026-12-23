#!/usr/bin/env python3
"""report.py diff|speed <work dir> — summarise what run.sh wrote."""
import collections
import os
import statistics
import struct
import sys

mode, W = sys.argv[1:]


def recs(c):
    with open(f"{W}/corpus/{c}.bin", "rb") as fh:
        d = fh.read()
    p, r = 0, []
    while p < len(d):
        n = struct.unpack_from("<I", d, p)[0]
        r.append(d[p + 4:p + 4 + n])
        p += 4 + n
    return r


def lines(path):
    with open(path) as fh:
        return [x.split() for x in fh]


def kinds(a, b):
    if "P" in (b[0], b[2]):
        yield "PANIC"
    if a[0] != b[0] and b[0] != "P":
        yield "sqli missed" if a[0] == "1" else "sqli extra"
    elif a[1] != b[1] and b[0] != "P":
        yield "fingerprint"
    if a[2] != b[2] and b[2] != "P":
        yield "xss missed" if a[2] == "1" else "xss extra"


if mode == "diff":
    cols = ["sqli missed", "sqli extra", "fingerprint", "xss missed", "xss extra", "PANIC"]
    classes = sorted(f[:-4] for f in os.listdir(W + "/corpus") if f.endswith(".bin"))
    vals = {c: recs(c) for c in classes}
    for ref, p in (("c-O2", "rust"), ("c-base", "rust"), ("c-O2", "go"), ("c-O2", "c-base")):
        print(f"\n{p} against {ref} (values that differ; examples in out/{p}-vs-{ref}.tsv)")
        print(f"{'class':10}{'values':>9}" + "".join(f"{c:>13}" for c in cols))
        with open(f"{W}/out/{p}-vs-{ref}.tsv", "w") as ex:
            for c in classes:
                a, b = lines(f"{W}/out/{ref}.{c}"), lines(f"{W}/out/{p}.{c}")
                if not len(a) == len(b) == len(vals[c]):
                    sys.exit(f"{c}: {ref} answered {len(a)}, {p} {len(b)} of {len(vals[c])} values")
                n = collections.Counter()
                for v, x, y in zip(vals[c], a, b):
                    for k in kinds(x, y):
                        n[k] += 1
                        ex.write(f"{c}\t{k}\t{' '.join(x)}\t{' '.join(y)}\t{v[:300]!r}\n")
                print(f"{c:10}{len(a):9}" + "".join(f"{n[k]:13}" for k in cols))
else:
    t = collections.defaultdict(lambda: ([], []))
    for p, c, s, x in lines(W + "/speed/thr.txt"):
        t[c, p][0].append(float(s))
        t[c, p][1].append(float(x))
    print(f"\nmean ns per value, median of the repetitions (spread)\n{'class':8}{'program':9}{'sqli':>20}{'xss':>20}")
    for (c, p), v in t.items():
        print(f"{c:8}{p:9}" + "".join(
            f"{statistics.median(q):12.0f} ({(max(q) - min(q)) / statistics.median(q):4.0%})" for q in v))
    print("\nbenign, best time per value (ns, ~40 ns of clock included)")
    for p in ("c-O2", "rust", "go"):
        r = lines(f"{W}/speed/lat.benign.{p}")
        for i, d in enumerate(("sqli", "xss")):
            q = sorted(int(x[i]) for x in r)
            print(f"{p:6}{d:5} p50 {q[len(q) // 2]:7}  p99 {q[len(q) * 99 // 100]:8}  max {q[-1]:9}")
    names = lines(W + "/corpus/patho.names")
    print("\nrepeated tokens: ms at 64 KB, and growth from 16 to 64 KB (4x = linear, 16x = quadratic); >= 1 ms only")
    lat = {p: lines(f"{W}/speed/lat.patho.{p}") for p in ("c-O2", "rust", "go")}
    for i in range(2, len(names), 3):
        for d in (0, 1):
            m = [int(r[i][d]) / 1e6 for r in lat.values()]
            if max(m) >= 1:
                g = [int(r[i][d]) / max(1, int(r[i - 1][d])) for r in lat.values()]
                print(f"{names[i][0]:13}{('sqli', 'xss')[d]:5}" + "".join(
                    f"  {p} {a:8.2f} ({b:4.1f}x)" for p, a, b in zip(lat, m, g)))
    print("\nallocations per value (sqli xss); the C code allocates nothing")
    for r in lines(W + "/speed/alloc.txt"):
        print("  ", *r)
    with open(W + "/speed/load.txt") as fh:
        print("\nload at the end:", fh.read().strip())
