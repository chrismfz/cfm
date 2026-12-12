#!/usr/bin/env bash
# scripts/waf_corpus/gotestwaf.sh — run GoTestWAF's test cases through the
# in-path WAF and print detection / false-positive numbers per rule.
#
#   scripts/waf_corpus/gotestwaf.sh [run.lua options]
#   make waf-corpus-gotestwaf ARGS="--out /tmp/after.tsv --baseline /tmp/before.tsv"
#
# GoTestWAF (github.com/wallarm/gotestwaf, MIT) is a WAF-evasion test suite:
# its payloads go out through encoders (Base64, URL, JS unicode, XML entity…)
# and placeholders (URL path / param, headers, JSON, form, multipart, SOAP,
# GraphQL, raw requests), which BlazeHTTP's corpus barely covers. Its benign
# side is small (testcases/false-pos): read its FP rate as a sanity check, and
# BlazeHTTP / the fleet logs for false positives.
#
# It is fetched at a pinned commit into a cache outside this repository.
# gotestwaf_export.go is copied into that checkout and run with `go run`
# (GoTestWAF's own encoders and placeholders, no network sends), which writes
# one raw request per file; run.lua then reads those like BlazeHTTP's. The
# export happens ONCE per (test cases, exporter, Go version) and is kept: GoTestWAF
# picks random parameter names per request, so a re-export would make earlier
# --out files incomparable. `go run` downloads GoTestWAF's Go dependencies
# (checked against its go.sum). Never vendor its cases or code into CFM.
#
# Env: GOTESTWAF_DIR     an existing checkout to use instead of fetching
#      CFM_CORPUS_CACHE  cache root (default ${XDG_CACHE_HOME:-~/.cache}/cfm)
set -euo pipefail

GOTESTWAF_REPO="https://github.com/wallarm/gotestwaf.git"
GOTESTWAF_REV="5daeba073823a57e79ba922beef0c2d92a8dd776" # master, 2026-10-28

root="$(cd "$(dirname "$0")/../.." && pwd)"
exporter="$root/scripts/waf_corpus/gotestwaf_export.go"
command -v luajit >/dev/null 2>&1 || { echo "luajit is required" >&2; exit 1; }
command -v go >/dev/null 2>&1 || { echo "go is required to export GoTestWAF's cases" >&2; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is required" >&2; exit 1; }

cache="${CFM_CORPUS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/cfm}"
src="${GOTESTWAF_DIR:-}"
if [ -z "$src" ]; then
  command -v git >/dev/null 2>&1 || { echo "git is required to fetch GoTestWAF" >&2; exit 1; }
  src="$cache/gotestwaf-$GOTESTWAF_REV"
  if [ ! -d "$src/testcases" ]; then
    echo "fetching GoTestWAF $GOTESTWAF_REV into $src" >&2
    tmp="$src.tmp.$$"
    rm -rf "$tmp"
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "$tmp"
    git -C "$tmp" init -q
    git -C "$tmp" fetch -q --depth 1 "$GOTESTWAF_REPO" "$GOTESTWAF_REV"
    git -C "$tmp" -c advice.detachedHead=false checkout -q FETCH_HEAD
    got="$(git -C "$tmp" rev-parse HEAD)"
    if [ "$got" != "$GOTESTWAF_REV" ]; then
      echo "fetched $got, expected $GOTESTWAF_REV" >&2
      rm -rf "$tmp"
      exit 1
    fi
    # Publish with one rename. Another run may have published meanwhile:
    # then the rename fails (non-empty target) and that copy is kept. A
    # leftover without testcases/ is never another run's published copy.
    if [ -e "$src" ] && [ ! -d "$src/testcases" ]; then rm -rf "$src"; fi
    mv -T "$tmp" "$src" 2>/dev/null || rm -rf "$tmp"
    trap - EXIT
  fi
fi
[ -d "$src/testcases" ] || { echo "no testcases/ under $src" >&2; exit 1; }
src="$(cd "$src" && pwd)"

# The exported corpus is keyed by everything that shapes its bytes: the test
# cases and config.yaml (content, so an uncommitted edit in a GOTESTWAF_DIR
# checkout counts), the exporter, and the Go version (net/http serialises the
# requests). Any change makes a new corpus, never a silently different one.
# The commit prefix is only there to make the directory readable.
rev="$(git -C "$src" rev-parse HEAD 2>/dev/null || echo local)"
key="$( {
  (cd "$src" && find testcases config.yaml -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
  sha256sum < "$exporter"
  go env GOVERSION
} | sha256sum | cut -c1-12)"
corpus="$cache/gotestwaf-corpus-${rev:0:12}-$key"
if [ ! -f "$corpus/manifest.tsv" ]; then
  echo "exporting GoTestWAF's cases into $corpus" >&2
  out="$corpus.tmp.$$"
  # Per-run directory: two runs exporting at once must not delete each
  # other's copy of the exporter mid-build.
  cmd="cmd/cfm-export-$$"
  rm -rf "$out"
  trap 'rm -rf "$out" "${src:?}/$cmd"' EXIT
  mkdir -p "$out" "$src/$cmd"
  cp "$exporter" "$src/$cmd/main.go"
  # The ignore tag keeps the file out of CFM's build; drop it here.
  sed -i '1{/^\/\/go:build ignore$/d}' "$src/$cmd/main.go"
  # GoTestWAF's own module and go.sum, whatever the caller's Go environment.
  (cd "$src" && GOWORK=off GOFLAGS=-mod=mod go run "./$cmd" "$src/testcases" "$out")
  rm -rf "${src:?}/$cmd"
  # One rename, as for the fetch: a corpus another run published meanwhile
  # is kept (a second rename into it would nest a copy and double every
  # sample); a leftover without manifest.tsv is never a published one.
  if [ -e "$corpus" ] && [ ! -f "$corpus/manifest.tsv" ]; then rm -rf "$corpus"; fi
  mv -T "$out" "$corpus" 2>/dev/null || rm -rf "$out"
  [ -f "$corpus/manifest.tsv" ] || { echo "no exported corpus at $corpus" >&2; exit 1; }
  trap - EXIT
fi

cd "$root"
exec luajit scripts/waf_corpus/run.lua "$@" "$corpus"
