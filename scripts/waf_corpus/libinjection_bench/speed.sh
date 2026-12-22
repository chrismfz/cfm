#!/usr/bin/env bash
# scripts/waf_corpus/libinjection_bench/speed.sh <build dir> <corpus dir> <out dir>
# Time every implementation on one pinned core, ONE AT A TIME: parallel runs
# would share cache, memory bandwidth and turbo headroom. The programs take
# turns within each repetition, so a slow moment does not land on one of them.
# CPU=<n> picks the core, REPS (3) and SECS (0.12, per detector) the budget.
set -euo pipefail
B=$1 C=$2 O=$3; mkdir -p "$O"
CPU=${CPU:-$(($(nproc) - 1))}; REPS=${REPS:-3}; SECS=${SECS:-0.12}
PROGS="c-O2 c-O3 c-base rust go go-pgo"
: > "$O/thr.txt"
for ((r = 0; r < REPS; r++)); do
  for c in benign sqli xss large; do
    for p in $PROGS; do
      echo "$p $c $(taskset -c "$CPU" "$B/$p" thr "$C/$c.bin" "$SECS")" >> "$O/thr.txt"
    done
  done
done
for p in c-O2 rust go; do
  taskset -c "$CPU" "$B/$p" lat "$C/benign.bin" 0.5 > "$O/lat.benign.$p"
  taskset -c "$CPU" "$B/$p" lat "$C/patho.bin" 0.5 > "$O/lat.patho.$p"
done
for p in rust-count go; do
  for c in benign sqli; do echo "$p $c $("$B/$p" alloc "$C/$c.bin")"; done
done > "$O/alloc.txt"
uptime > "$O/load.txt"
