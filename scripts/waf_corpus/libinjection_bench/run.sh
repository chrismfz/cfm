#!/usr/bin/env bash
# scripts/waf_corpus/libinjection_bench/run.sh — compare the C libinjection
# with its Rust (saarw/libinjectionrs) and Go (corazawaf/libinjection-go)
# ports: same answers first, then speed. See README.md.
#
#   scripts/waf_corpus/libinjection_bench/run.sh [diff|speed|all]   (default all)
#
# Everything lands in a cache outside this repository. BlazeHTTP is GPL-3.0:
# read from there only, never vendored (as in ../blazehttp.sh).
# Env: CFM_CORPUS_CACHE (default ~/.cache/cfm), MUTANTS (1000000), JOBS (8),
#      CPU / REPS / SECS (speed.sh).
set -euo pipefail
C_REV=40946c5c6a0800a6d6c77d829635e66a6353a934       # v4.0.3
C_BASE_REV=85e252a28981d479822092bad235bb75beb7edfa  # what the Rust port was made from
BZ_REV=afc88a94d03db1cd52156c34c3c9c58053c9f658      # as ../blazehttp.sh
# The Rust and Go pins are in rs/Cargo.toml and go/go.mod.

mode=${1:-all}
case $mode in diff | speed | all) ;; *) echo "usage: run.sh [diff|speed|all]" >&2; exit 2 ;; esac
here=$(cd "$(dirname "$0")" && pwd)
for t in git gcc cargo go python3 taskset; do
  command -v "$t" >/dev/null || { echo "$t is required" >&2; exit 1; }
done
cache=${CFM_CORPUS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/cfm}
W=$cache/libinjection-bench; B=$W/build; mkdir -p "$B" "$W/out"

fetch() { # url rev dir
  [ -e "$3/.fetched" ] && return
  mkdir -p "$3"
  git -C "$3" init -q
  git -C "$3" fetch -q --depth 1 "$1" "$2"
  git -C "$3" -c advice.detachedHead=false checkout -q -f "$2"
  touch "$3/.fetched"
}
join() { local rc=0 p; for p in "$@"; do wait "$p" || rc=1; done; return $rc; }

li=https://github.com/libinjection/libinjection.git
fetch $li $C_REV "$W/c" & p1=$!
fetch $li $C_BASE_REV "$W/c-base" & p2=$!
fetch https://github.com/chaitin/blazehttp.git $BZ_REV "$W/blazehttp" & p3=$!
join $p1 $p2 $p3

cc_() { gcc "$1" -o "$B/$2" "$here/c/bench.c" "$3"/src/libinjection_{sqli,xss,html5}.c -I"$3/src" -DLIBINJECTION_VERSION='"bench"'; }
rust_() { # name extra-rustflags
  (cd "$here/rs" && CARGO_NET_GIT_FETCH_WITH_CLI=true RUSTFLAGS="$2" CARGO_TARGET_DIR="$B/target-$1" \
    cargo build -q --release --locked) && cp "$B/target-$1/release/libinjection-bench" "$B/$1"
}
pids=()
cc_ -O2 c-O2 "$W/c" & pids+=($!)
cc_ -O3 c-O3 "$W/c" & pids+=($!)
cc_ -O2 c-base "$W/c-base" & pids+=($!)
rust_ rust "" & pids+=($!)
rust_ rust-count "--cfg feature_count" & pids+=($!)
(cd "$here/go" && GOWORK=off go build -pgo=off -o "$B/go" .) & pids+=($!)
if [ ! -e "$W/corpus/.done" ] || [ "$here/corpus.py" -nt "$W/corpus/.done" ]; then
  (python3 -I "$here/corpus.py" "$W/c" "$W/blazehttp" "$W/corpus" "${MUTANTS:-1000000}" > "$W/corpus.txt" \
    && touch "$W/corpus/.done") & pids+=($!)
fi
join "${pids[@]}"
cat "$W/corpus.txt"

if [ "$mode" != speed ]; then
  # Each (program, class) pair is independent; xargs fails if any run does.
  for p in c-O2 c-base rust go; do for f in "$W"/corpus/*.bin; do echo "$p $(basename "$f" .bin)"; done; done \
    | B=$B W=$W xargs -P "${JOBS:-8}" -L1 bash -c 'timeout 300 "$B/$0" diff "$W/corpus/$1.bin" > "$W/out/$0.$1"'
  python3 -I "$here/report.py" diff "$W"
fi
if [ "$mode" != diff ]; then
  # A profile of ordinary values, for Go's profile-guided build.
  PGO_OUT=$B/cpu.pgo "$B/go" thr "$W/corpus/benign.bin" 2 > /dev/null
  (cd "$here/go" && GOWORK=off go build -pgo="$B/cpu.pgo" -o "$B/go-pgo" .)
  "$here/speed.sh" "$B" "$W/corpus" "$W/speed"
  python3 -I "$here/report.py" speed "$W"
fi
