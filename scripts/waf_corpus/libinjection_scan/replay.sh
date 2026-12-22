#!/bin/bash
# scripts/waf_corpus/libinjection_scan/replay.sh — what libinjection adds to
# TODAY'S rules: scan the node's kept access logs (values only, SQLi only),
# then send every hit that reached the origin through the Lua WAF this node
# runs now (/var/lib/cfm/lua, by ../run.lua), as a GET with the same path and
# query. A rule added since the request was logged then counts, so the answer
# does not wait for new logs. Read-only on the logs and the Lua.
#
# On a node, as root: set $W up as run.sh says, with ../run.lua copied there
# too, then:
#   nohup nice -n 19 ionice -c3 bash replay.sh > replay.log 2>&1 &
# JOBS (3) log files are read at once. Writes $W/v.tsv (hits, raw query last),
# $W/left.tsv (reached the origin, not an excluded path or fingerprint, and
# today's rules do not enforce) and prints counts, parameter names,
# fingerprints and shapes only. $W holds values and addresses: delete it.
# Not modelled: per-vhost excludes, and rules keyed on a header or a body.
set -u
W=${W:-$PWD}; cd "$W" || exit 1
umask 077
D=${D:-/var/log/cfm-edge}; LUA=${LUA:-/var/lib/cfm/lua}
LJ=${LJ:-$(ls /usr/lib/cfm-edge/luajit/bin/luajit-* | head -1)}
rm -rf part samples configs; mkdir part samples configs; ln -s "$LUA" configs/lua
export W
one() {
  n=$(basename "$1")
  case $1 in *.gz) zcat "$1";; *) cat "$1";; esac \
    | LC_ALL=C grep -aF ' uri=' | LC_ALL=C grep -aF '?' \
    | LC_ALL=C awk -f "$W/extract.awk" 2> "part/$n.x" | "$W/qscan" -v > "part/$n.tsv" 2> "part/$n.q"
  echo "${PIPESTATUS[*]}" > "part/$n.rc"
}
export -f one
ls "$D"/access.log "$D"/access.log-* | xargs -P "${JOBS:-3}" -I{} bash -c 'one {}'
bad=$(cat part/*.rc | grep -vxc '0 0 0 0 0'); echo "files=$(ls part/*.rc | wc -l) failed=$bad"
cat part/*.tsv > v.tsv
cat part/*.x part/*.q | awk '{for(i=1;i<=NF;i++){split($i,a,"="); if(a[2]!="") s[a[1]]+=a[2]}}
  END{printf "requests_with_query=%d values=%d hits=%d\n", s["with_query"], s["params"], s["hits"]}'
LC_ALL=C awk -F'\t' '{k[$3]++} END{printf "origin=%d edge=%d\n", k["O"], k["E"]}' v.tsv
LC_ALL=C awk -F'\t' '$3=="O" { if ($2 ~ /^\/+__cfm_/) {c++; next} if ($2 ~ /\/cpsess[0-9]+\//) {p++; next}
    if ($9=="1c") {o++; next} if ($9=="n)on)") {j++; next} print }
  END{printf "excluded: cfm_paths=%d panel=%d fp_1c=%d fp_n)on)=%d\n", c, p, o, j > "/dev/stderr"}' v.tsv > cand.tsv 2> excl.txt
cat excl.txt
# one sample per distinct request line (run.lua: .black = the WAF is asked)
LC_ALL=C awk -F'\t' '{ r=$2 "?" $12; if (!(r in id)) { id[r]=++n
    f=sprintf("samples/%07d.black", n)
    printf "GET %s HTTP/1.1\r\nHost: waf-corpus.example\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36\r\nAccept: */*\r\nAccept-Language: el\r\n\r\n", r > f; close(f) }
    printf "%07d.black\t%s\n", id[r], $0 }' cand.tsv > cand.id
if [ -s cand.id ]; then
  "$LJ" run.lua --out waf.tsv samples > waf.txt 2>&1 || { tail -5 waf.txt; exit 1; }
else printf 'path\tlabel\toutcome\n' > waf.tsv; fi
LC_ALL=C awk -F'\t' 'NR==FNR { if (FNR>1) { sub(/.*\//,"",$1); o[$1]=$3; r[$1]=$5 } next }
  { if (!($1 in o)) {miss++; next} c[o[$1]]++
    if (o[$1]!="block" && o[$1]!~/^challenge/) print o[$1] "\t" r[$1] "\t" $0 }
  END{ for (k in c) printf "today: %s=%d\n", k, c[k] > "/dev/stderr"; printf "today: not_run=%d\n", miss > "/dev/stderr" }' waf.tsv cand.id > left.tsv
echo "left=$(wc -l < left.tsv) requests=$(cut -f3 left.tsv | sort -u | wc -l) client_path_pairs=$(awk -F'\t' '{print $9"|"$5}' left.tsv | sort -u | wc -l)"
echo "today, by headline rule: $(LC_ALL=C awk -F'\t' 'FNR>1 && $5!="" {n[$5" "$3]++} END{for(k in n) printf "%s=%d; ", k, n[k]}' waf.tsv)"
echo "-- count, param, fingerprint, bot, status, keywords, shape"
awk -F'\t' '{print $11"\t"$12"\t"$8"\t"$7"\t"$14"\t"$13}' left.tsv | sort | uniq -c | sort -rn | head -"${TOP:-150}"
