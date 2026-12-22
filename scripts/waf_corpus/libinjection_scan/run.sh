#!/bin/bash
# scripts/waf_corpus/libinjection_scan/run.sh — run libinjection over a node's
# edge access logs, read-only, and keep the hits on the node.
#
# Used for the 2026-12-19 re-measurement (docs/waf.md "libinjection,
# re-measured 2026-12-19"). On a node, as root:
#
#   W=/root/cfm-libinj-$(date -u +%Y%m%d); mkdir -p $W && cd $W
#   git clone -q https://github.com/libinjection/libinjection.git src
#   git -C src checkout -q 40946c5c6a0800a6d6c77d829635e66a6353a934   # v4.0.3
#   cp <this dir>/{qscan.c,extract.awk,run.sh,agg.sh} $W/
#   gcc -O2 -o qscan qscan.c src/src/libinjection_{sqli,xss,html5}.c -Isrc/src
#   nohup nice -n 19 ionice -c3 bash run.sh > run.log 2>&1 &   # from $W
#   bash agg.sh                                # when run.sh has finished
#
# It reads every access.log* of the edge (rotated, gz and live), keeps the
# requests with a query, and writes the libinjection hits to $W/hits.tsv:
# host, path, O (reached the origin) or E (the edge answered), status, UA
# class (b = a bot-like UA), client address, mode, parameter, fingerprint,
# a value shape (letters -> a, digits -> 9) and the SQL / HTML keywords seen.
# Client addresses and values never leave the node: agg.sh prints counts,
# parameter names, fingerprints and shapes only. Delete $W when done.
W=${W:-$PWD}; cd "$W" || exit 1      # run from $W (above), or set W
D=/var/log/cfm-edge
: > "$W/hits.tsv"                      # a re-run starts over, like totals.txt
date -u +start=%FT%TZ > "$W/totals.txt"
for f in $(ls -tr $D/access.log-* 2>/dev/null) $D/access.log; do
  case $f in *.gz) c="zcat $f";; *) c="cat $f";; esac
  echo "file $f" >> "$W/totals.txt"
  $c | LC_ALL=C grep -aF ' uri=' | LC_ALL=C grep -aF '?' \
     | LC_ALL=C awk -f "$W/extract.awk" 2>>"$W/totals.txt" \
     | "$W/qscan" >> "$W/hits.tsv" 2>>"$W/totals.txt"
done
date -u +end=%FT%TZ >> "$W/totals.txt"
