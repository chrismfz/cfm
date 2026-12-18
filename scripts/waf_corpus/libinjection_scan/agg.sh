#!/bin/bash
# scripts/waf_corpus/libinjection_scan/agg.sh — summarise run.sh's hits on the
# node: counts per mode, the per-value hits that reached the origin grouped by
# (mode, parameter, fingerprint), and what the measured excludes leave.
# Prints no client address and no value (only shapes and keywords).
W=${W:-/root/cfm-libinj-20261219}
grep -h -E '^extract|^qscan' "$W/totals.txt" | awk '{for(i=1;i<=NF;i++){split($i,a,"="); if(a[2]!="") s[a[1]]+=a[2]}} END{printf "TOT lines=%d params=%d hits=%d\n", s["lines"], s["params"], s["hits"]}'
awk -F'\t' '{m[$7" "$3]++} END{for(k in m) printf "MODE %s %d\n", k, m[k]}' "$W/hits.tsv" | sort
# per value, reached the origin: what the excludes of docs/waf.md remove
awk -F'\t' '$3=="O" && $7 ~ /^v:/ { t++
  if ($2 ~ /^\/+__cfm_/) {cfm++; next}
  if ($2 ~ /\/cpsess[0-9]+\//) {panel++; next}
  if ($9=="1c") {fp1c++; next}
  if ($9=="n)on)") {fpj++; next}
  left++; L[$7" "$8" "$9" "$11]++ }
 END { printf "v_O=%d cfm_paths=%d panel=%d fp_1c=%d fp_n)on)=%d left=%d\n", t, cfm, panel, fp1c, fpj, left
  for (k in L) printf "  L %d %s\n", L[k], k }' "$W/hits.tsv" | sort -k2,2nr
awk -F'\t' '$3=="E" && $7 ~ /^v:/ && ($9=="1c" || $9=="n)on)"){n++} END{printf "E_v_excluded_fp=%d\n", n+0}' "$W/hits.tsv"
