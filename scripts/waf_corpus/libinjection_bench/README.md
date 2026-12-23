# libinjection: C, Rust and Go compared

Gives the C library and its two ports the same values and compares first the
answers, then the speed. It is a one-off tool for the choice in
`docs/ROADMAP.md` §1 ("libinjection SQLi tokenizer"): nothing here is
packaged, run by CI or used by the daemon.

```bash
scripts/waf_corpus/libinjection_bench/run.sh diff    # same answers? (~1 min)
scripts/waf_corpus/libinjection_bench/run.sh speed   # ~1 min, wants an idle machine
```

Sources, builds and results go to `~/.cache/cfm/libinjection-bench`; the
values that differ are in `out/*-vs-*.tsv`. Pinned: C v4.0.3 (`40946c5c`), the
C commit the Rust port was made from (`85e252a2`, 2025-02-28), Rust
`saarw/libinjectionrs` `597f5810`, Go `corazawaf/libinjection-go` v0.3.7. The
corpus is public (`corpus.py` lists the classes); real traffic is
`../libinjection_scan`, which stays on the nodes.

## Result, 2026-12-22 (Xeon E5-2640 v4, one pinned core)

Values answered differently from C v4.0.3:

| values | Rust | Go |
|---|---|---|
| 80,891 SQLi samples | **1,771 missed** | 0 |
| 81,394 XSS samples | 194 missed | 9 missed |
| 27,991 benign (BlazeHTTP) | 0 | 1 (C flags its XSS, Go does not) |
| 940,744 mutants, SQLi | 4,984 missed, 217 extra | 1 missed |
| 940,744 mutants, XSS | 739 missed, 63 extra | 1,433 missed, 75 extra |

No port panicked. ASan + UBSan over the C code (run by hand, leak check off)
found nothing on the whole corpus.

- **Rust.** Its age explains most of the XSS misses (184 of 194 are values the
  old C misses too) but only 12 of the SQLi ones: against its own base it still
  misses 1,759. The misses contain a phrase of three or more words
  (`IN BOOLEAN MODE`, `IN SHARE MODE`, `CREATE OR REPLACE FUNCTION`) or a
  lower-case `into outfile`, which it compares case-sensitively
  (`handle_three_token_whitelist`). Last commit 2025-09-05.
- **Go.** SQLi matches C but for one mutant. XSS differs in how an attribute
  name is matched: C takes a prefix (`xlink:href`, `xmlns:x`, `onerrorx`), Go
  the exact name, and Go drops NULs inside the name.

Mean ns per value:

| | C -O2 | C -O3 | Rust | Go |
|---|---|---|---|---|
| benign, SQLi | 1,443 | 1,333 | 5,523 | 1,391 |
| benign, XSS | 1,700 | 1,582 | 1,370 | 1,730 |
| SQLi samples, SQLi | 2,162 | 2,053 | 11,862 | 2,640 |

The median benign value costs C 0.5 µs for SQLi, Rust 1.6 µs, Go 0.5 µs. All
three grow linearly with 30 repeated tokens up to 64 KB (worst at 64 KB: C
4 ms, Rust 44 ms, Go 7 ms). Per benign value the SQLi check allocates 15 times
in Rust and 4 in Go; C never allocates.

Not measured: coverage-guided fuzzing, and the cost of the call from the edge
(LuaJIT FFI, or C from a Rust module).
