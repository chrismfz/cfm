#!/usr/bin/env bash
# scripts/cfm-edge-waf-guard.sh: a cfm_waf_rules drop-in on a cfm-edge
# without the native WAF engine (no cfm_waf_v1) is moved aside, so the edge
# starts; with the engine, without the directive (a comment), or when it
# cannot tell, nothing changes. It always exits 0.
set -euo pipefail
cd "$(dirname "$0")/../.."
G=scripts/cfm-edge-waf-guard.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

run() { CFM_WAF_DROPIN="$tmp/cfm-waf.conf" CFM_GEO_DROPIN="$tmp/cfm-geo.conf" CFM_TABLES_DROPIN="$tmp/cfm-tables.conf" CFM_FP_DROPIN="$tmp/cfm-fp.conf" CFM_EDGE_BIN="$tmp/cfm-edge" sh "$G" "$@"; }
reset() {
    rm -f "$tmp/cfm-waf.conf" "$tmp/cfm-waf.conf.disabled" "$tmp/cfm-edge"
    printf '%s' "$1" >"$tmp/cfm-waf.conf"
    [ -n "$2" ] && printf '%s' "$2" >"$tmp/cfm-edge"
    return 0
}
DROP=$'# Written by `cfm edge waf on`\ncfm_waf_rules /usr/share/cfm/configs/cfm-waf.rules;\n'

reset "$DROP" $'\177ELF cfm_certs_lookup_v1'
run prestart >/dev/null
[ ! -e "$tmp/cfm-waf.conf" ] && [ -f "$tmp/cfm-waf.conf.disabled" ] || fail "prestart without the engine: not moved aside"
[ "$(cat "$tmp/cfm-waf.conf.disabled")" = "$(printf '%s' "$DROP")" ] || fail "the moved file changed"
ok "prestart, no cfm_waf_v1: moved aside"

reset "$DROP" $'\177ELF cfm_certs_lookup_v1'
run deploy >/dev/null
[ ! -e "$tmp/cfm-waf.conf" ] || fail "deploy without the engine: not moved aside"
ok "deploy, no cfm_waf_v1: moved aside"

# a second time: the first aside copy is kept, the second gets its own name
printf 'older\n' >"$tmp/cfm-waf.conf.disabled"
printf '%s' "$DROP" >"$tmp/cfm-waf.conf"
run prestart >/dev/null
[ ! -e "$tmp/cfm-waf.conf" ] && [ "$(cat "$tmp/cfm-waf.conf.disabled")" = older ] \
    && ls "$tmp"/cfm-waf.conf.disabled.* >/dev/null 2>&1 || fail "a second move overwrote the first aside copy"
rm -f "$tmp"/cfm-waf.conf.disabled.*
ok "an earlier aside copy is kept"

reset "$DROP" $'\177ELF cfm_waf_loaded_v1 cfm_waf_v1'
run prestart >/dev/null
[ -f "$tmp/cfm-waf.conf" ] || fail "with the engine: moved"
ok "with cfm_waf_v1: kept"

reset "$DROP" $'\177ELF old'
out=$(run status)
[ -f "$tmp/cfm-waf.conf" ] && [[ $out == *"would move"* ]] || fail "status changed something or said nothing: $out"
ok "status: changes nothing"

reset $'# cfm_waf_rules /x;\n  # off for now\n' $'\177ELF old'
run prestart >/dev/null
[ -f "$tmp/cfm-waf.conf" ] || fail "a commented-out directive: moved"
ok "only a comment: kept"

reset "$DROP" ""
run prestart >/dev/null
[ -f "$tmp/cfm-waf.conf" ] || fail "no binary: moved"
ok "no binary: kept (an unknown is not a decision)"

rm -f "$tmp/cfm-waf.conf"
run prestart >/dev/null || fail "no drop-in: exit status"
ok "no drop-in: nothing to do"

reset "$DROP" $'\177ELF old'
chmod 000 "$tmp/cfm-edge"
if [ "$(id -u)" -ne 0 ]; then
    run prestart >/dev/null
    [ -f "$tmp/cfm-waf.conf" ] || fail "unreadable binary: moved"
    ok "unreadable binary: kept"
fi
chmod 644 "$tmp/cfm-edge"
# The country and ASN table's drop-in, by its own symbol, each on its own.
GEO=$'# Written by `cfm edge geo on`\ncfm_geo_table /var/lib/cfm/edge-geo.bin;\n'
reset "$DROP" $'\177ELF cfm_waf_v1'
printf '%s' "$GEO" >"$tmp/cfm-geo.conf"
run prestart >/dev/null
[ -f "$tmp/cfm-waf.conf" ] && [ ! -e "$tmp/cfm-geo.conf" ] && [ -f "$tmp/cfm-geo.conf.disabled" ] \
    || fail "an engine without cfm_native_status_v1: only cfm-geo.conf moves"
rm -f "$tmp"/cfm-geo.conf.disabled
reset "$DROP" $'\177ELF cfm_waf_v1'
printf '%smap 1 $cfm_geo_native { default on; }\n' "$GEO" >"$tmp/cfm-geo.conf"
run prestart | grep -q 'the daemon does its work (cfm edge geo on, once' || fail "native on: the way back is not named"
[ ! -e "$tmp/cfm-geo.conf" ] && grep -q cfm_geo_native "$tmp/cfm-geo.conf.disabled" || fail "native on: the whole file moves"
rm -f "$tmp"/cfm-geo.conf.disabled
# the shadow's names its step back
reset "$DROP" $'\177ELF cfm_waf_v1'
printf '%s' "$GEO" >"$tmp/cfm-geo.conf"
run prestart | grep -q 'cfm edge geo on, then cfm edge geo native off, once' || fail "shadow: the way back is not named"
rm -f "$tmp"/cfm-geo.conf.disabled
# an older file, with the map nothing reads any more: the same
reset "$DROP" $'\177ELF cfm_waf_v1'
printf '%smap 1 $cfm_geo_native { default on; }\nmap 1 $cfm_geo_alone { default on; }\n' "$GEO" >"$tmp/cfm-geo.conf"
run prestart | grep -q '(cfm edge geo on, once' || fail "an older file: the way back is not named"
rm -f "$tmp"/cfm-geo.conf.disabled
reset "$DROP" $'\177ELF cfm_native_status_v1'
printf '%s' "$GEO" >"$tmp/cfm-geo.conf"
run deploy >/dev/null
[ ! -e "$tmp/cfm-waf.conf" ] && [ -f "$tmp/cfm-geo.conf" ] || fail "with cfm_native_status_v1 only: cfm-geo.conf stays"
printf '# cfm_geo_table /x;\n' >"$tmp/cfm-geo.conf"
reset "$DROP" $'\177ELF old'
run deploy >/dev/null
[ -f "$tmp/cfm-geo.conf" ] || fail "a commented-out cfm_geo_table: moved"
rm -f "$tmp/cfm-geo.conf"
ok "cfm_geo_table: its own symbol, apart from the engine's"
# The edge tables.
rm -f "$tmp/cfm-waf.conf"
printf 'cfm_tables /var/lib/cfm/edge-tables.bin;\n' >"$tmp/cfm-tables.conf"
printf 'ELF cfm_native_status_v1' >"$tmp/cfm-edge"
run prestart | grep -q '(cfm edge tables on, once' || fail "cfm_tables: the way back is not named"
[ ! -e "$tmp/cfm-tables.conf" ] && [ -f "$tmp/cfm-tables.conf.disabled" ] || fail "cfm_tables without its symbol: not moved aside"
mv "$tmp/cfm-tables.conf.disabled" "$tmp/cfm-tables.conf"
printf 'ELF cfm_tables_ban_v1' >"$tmp/cfm-edge"
run prestart >/dev/null
[ -f "$tmp/cfm-tables.conf" ] || fail "cfm_tables with its symbol: moved"
rm -f "$tmp/cfm-tables.conf"
ok "cfm_tables: its own symbol"
# The fingerprints' switch, which only an operator writes.
rm -f "$tmp/cfm-waf.conf"
printf 'cfm_fp off;\n' >"$tmp/cfm-fp.conf"
printf 'ELF cfm_native_status_v1' >"$tmp/cfm-edge"
run prestart | grep -q '(put it back, once' || fail "cfm_fp: the way back is not named"
[ ! -e "$tmp/cfm-fp.conf" ] && [ -f "$tmp/cfm-fp.conf.disabled" ] || fail "cfm_fp without the hook: not moved aside"
mv "$tmp/cfm-fp.conf.disabled" "$tmp/cfm-fp.conf"
printf 'ELF ngx_ssl_cfm_client_hello_hook' >"$tmp/cfm-edge"
run prestart >/dev/null
[ -f "$tmp/cfm-fp.conf" ] || fail "cfm_fp with the hook: moved"
ok "cfm_fp: its own symbol"
echo "check_edge_waf_guard: ok"
