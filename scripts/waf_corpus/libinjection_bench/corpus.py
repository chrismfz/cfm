#!/usr/bin/env python3
"""Build the libinjection benchmark corpus.

    corpus.py <libinjection checkout> <blazehttp checkout> <out dir> [mutants]

Every class is one file of records: a u32 little-endian length, then the bytes
(so NUL and invalid UTF-8 survive). The output is deterministic: fixed seed,
sorted inputs. Classes:
  sqli, xss  libinjection's own data/ samples (attacks)
  upstream   the --INPUT-- blocks of libinjection's tests/
  benign     query / form values of BlazeHTTP's .white requests, plus
             libinjection's false_positives.txt
  black      the same values of BlazeHTTP's .black requests
  large      4 / 16 / 64 KB fields made of benign values
  patho      repeated tokens at 4 / 16 / 64 KB (names in patho.names)
  mutants    random edits of all of the above (equivalence check only)
"""
import glob
import json
import os
import random
import struct
import sys
from urllib.parse import unquote_to_bytes

TOKENS = [b"'", b'"', b"`", b"--", b"#", b"/*", b"*/", b"/*!", b"(", b")", b";", b",",
          b"\\", b"\x00", b"\t", b"\r", b"\n", b"\xa0", b"\xff", b"<", b">", b"=", b"&#",
          b"&#x6a;", b"<!--", b"<![CDATA[", b"<?", b"<%", b"javascript:", b" onerror=",
          b"style=", b"xlink:href=", b" union select ", b" or 1=1", b"1e", b"0x", b"x'",
          b"n'", b"q'(", b"@@", b"$$", b"{", b"}", b" and ", b"|", b"&&", b" like ", b"sleep("]
PATHO = [("lparen", b"("), ("quote1", b"'"), ("quote2", b'"'), ("backslash", b"\\"),
         ("bs_quote", b"\\'"), ("comment_open", b"/*"), ("comment_pair", b"/**/"),
         ("dashes", b"--"), ("semicolon", b";"), ("minus_one", b"-1"), ("one_comma", b"1,"),
         ("select_paren", b"select("), ("dollar", b"$"), ("dollar_tag", b"$a"), ("qstr", b"q'("),
         ("at", b"@"), ("bracket", b"["), ("tick", b"`"), ("dot", b"."), ("spaces", b" "),
         ("nul", b"\x00"), ("lt", b"<"), ("lt_a", b"<a "), ("lt_bang", b"<!"),
         ("cdata", b"<![CDATA["), ("html_comment", b"<!--"), ("lt_pct", b"<%"),
         ("attr", b"a=b "), ("amp_entity", b"&#0"), ("letters", b"a")]


def php_values(qs):
    for part in qs.split(b"&"):
        _, eq, v = part.partition(b"=")
        if eq and v:
            yield unquote_to_bytes(v.replace(b"+", b" "))


def json_strings(o):
    if isinstance(o, str):
        yield o.encode("utf-8", "surrogatepass")
    elif isinstance(o, dict):
        for v in o.values():
            yield from json_strings(v)
    elif isinstance(o, list):
        for v in o:
            yield from json_strings(v)


def request_values(raw):
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, _, body = raw.partition(b"\n\n")
    parts = head.split(b"\n", 1)[0].split(b" ")
    if len(parts) > 1 and b"?" in parts[1]:
        yield from php_values(parts[1].split(b"?", 1)[1])
    low = head.lower()
    if b"x-www-form-urlencoded" in low:
        yield from php_values(body.strip(b"\r\n"))
    elif b"json" in low:
        try:
            yield from json_strings(json.loads(body))
        except (ValueError, RecursionError):
            pass


def samples(pattern):
    for f in sorted(glob.glob(pattern)):
        with open(f, "rb") as fh:
            for line in fh:
                line = line.rstrip(b"\r\n")
                if line and not line.startswith(b"#"):
                    yield unquote_to_bytes(line.replace(b"+", b" "))


def blaze(root, ext):
    files = glob.glob(os.path.join(root, "testcases", "**", "*." + ext), recursive=True)
    if not files:
        sys.exit(f"no .{ext} samples under {root}/testcases")
    for f in sorted(files):
        with open(f, "rb") as fh:
            yield from request_values(fh.read())


def upstream(root):
    for f in sorted(glob.glob(os.path.join(root, "tests", "test-*.txt"))):
        with open(f, "rb") as fh:
            t = fh.read()
        if b"--INPUT--" in t and b"--EXPECTED--" in t:
            yield t.split(b"--INPUT--", 1)[1].split(b"--EXPECTED--", 1)[0].strip(b"\r\n")


def mutate(r, pool):
    b = bytearray(r.choice(pool)[:2000])
    for _ in range(r.randint(1, 4)):
        k, p = r.randrange(6), r.randint(0, len(b))
        if k <= 1:
            b[p:p] = r.choice(TOKENS)
        elif k == 2 and b:
            b[min(p, len(b) - 1)] = r.randrange(256)
        elif k == 3:
            del b[p:p + r.randint(1, 8)]
        elif k == 4:
            b = b[:p]
        else:
            o = r.choice(pool)[:2000]
            b[p:] = o[r.randint(0, len(o)):]
    return bytes(b)


def write(out, name, items, dedupe=True):
    if dedupe:
        items = dict.fromkeys(items)
    items = [i for i in items if i]
    if not items:
        sys.exit(f"class {name} is empty")
    with open(os.path.join(out, name + ".bin"), "wb") as fh:
        for i in items:
            fh.write(struct.pack("<I", len(i)) + i)
    lens = sorted(map(len, items))
    print(f"{name:9} {len(items):8} values  p50 {lens[len(lens) // 2]:6} B  "
          f"p99 {lens[len(lens) * 99 // 100]:6} B  max {lens[-1]:6} B")
    return items


def main():
    if len(sys.argv) not in (4, 5):
        sys.exit(__doc__)
    li, bz, out = sys.argv[1:4]
    n = int(sys.argv[4]) if len(sys.argv) > 4 else 1000000
    os.makedirs(out, exist_ok=True)
    r = random.Random(20261222)
    data = os.path.join(li, "data")
    pool = []
    pool += write(out, "sqli", samples(data + "/sqli-*.txt"))
    pool += write(out, "xss", samples(data + "/xss-*.txt"))
    pool += write(out, "upstream", upstream(li))
    benign = write(out, "benign", list(blaze(bz, "white")) + list(samples(data + "/false_positives.txt")))
    pool += write(out, "black", blaze(bz, "black"))
    # Attacks and benign values weigh the same in the mutation pool.
    pool += r.sample(benign, min(len(benign), len(pool)))
    large = []
    for size in (4096, 16384, 65536):
        for _ in range(40):
            b = b""
            while len(b) < size:
                b += r.choice(benign) + b" "
            large.append(b[:size])
    write(out, "large", large)
    names, patho = [], []
    for name, tok in PATHO:
        for size in (4096, 16384, 65536):
            names.append(f"{name}\t{size}")
            patho.append((tok * (size // len(tok) + 1))[:size])
    write(out, "patho", patho, dedupe=False)
    with open(os.path.join(out, "patho.names"), "w") as fh:
        fh.write("\n".join(names) + "\n")
    write(out, "mutants", (mutate(r, pool) for _ in range(n)))


main()
