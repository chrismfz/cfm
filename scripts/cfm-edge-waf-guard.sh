#!/bin/sh
# cfm-edge-waf-guard.sh — keep a drop-in away from a cfm-edge that does not
# know its directive: the native WAF engine's (`cfm_waf_rules`, cfm-edge
# NATIVE-WAF.md) and the country and ASN table's (`cfm_geo_table`,
# NATIVE-GEO.md), the edge tables' (`cfm_tables` in cfm-tables.conf, by
# `cfm edge tables on`; NATIVE-TABLES.md), and the fingerprints' switch (`cfm_fp off;` in
# cfm-fp.conf, which only an operator writes; NATIVE-FP.md).
#
# `cfm edge waf on` writes /etc/cfm-edge/cfm-waf.conf and `cfm edge geo on`
# cfm-geo.conf, which cfm-edge.conf includes as cfm-waf.con[f] and
# cfm-geo.con[f]. An older cfm-edge refuses the whole config for them, so a
# downgrade would leave the edge DOWN at its next cold start (and every reload
# failing). Whether a binary knows a directive is told by a symbol it exports
# (cfm_waf_v1, cfm_native_status_v1, cfm_tables_ban_v1, ngx_ssl_cfm_client_hello_hook). Without it this script moves the drop-in
# aside (<name>.disabled, which the glob does not match), so the edge starts
# without that part; the Lua (the geo table: the daemon) does its work, as it
# does without the drop-in.
# `cfm edge waf on` / `cfm edge geo on` puts it back once cfm-edge knows it, and so
# does the package deploy's default (`cfm edge waf default`, `cfm edge geo default`).
#
# Usage: cfm-edge-waf-guard.sh prestart|deploy|status
#   prestart  before every start of the edge (cfm-edge-listen-v6.service runs
#             it, before its own config test)
#   deploy    once from the package deploy, before the edge config is tested
#   status    say what it would do, change nothing
#
# It never adds anything, and never touches a drop-in without the directive.
# It changes nothing when it cannot tell (no binary, an unreadable binary or
# drop-in): an unknown is not a decision. It always exits 0.
#
# Test seams: CFM_WAF_DROPIN, CFM_GEO_DROPIN, CFM_TABLES_DROPIN, CFM_FP_DROPIN, CFM_EDGE_BIN.

set -u

EDGE_BIN=${CFM_EDGE_BIN:-/usr/sbin/cfm-edge}
TAG="CFM edge drop-in guard"

say() { echo "$TAG: $*"; }

mode=${1:-status}
case $mode in
    prestart|deploy|status) ;;
    *)
        echo "Usage: $0 prestart|deploy|status" >&2
        exit 0
        ;;
esac

# guard DROPIN DIRECTIVE SYMBOL COMMAND
guard() {
    dropin=$1 directive=$2 symbol=$3 cmd=$4
    [ -e "$dropin" ] || [ -L "$dropin" ] || return 0
    if [ ! -r "$dropin" ]; then
        say "WARNING: cannot read $dropin; changing nothing"
        return 0
    fi
    # The directive outside a comment (nginx's: a '#' that begins a token).
    if ! LC_ALL=C awk -v d="$directive" '
            { c = $0; i = match(c, /(^|[ \t])#/); if (i) c = substr(c, 1, i - 1)
              if (c ~ ("(^|[ \t;])" d "([ \t]|$)")) f = 1 }
            END { exit f ? 0 : 1 }' "$dropin"; then
        [ "$mode" = status ] && say "no $directive in $dropin: nothing to guard"
        return 0
    fi
    if [ ! -e "$EDGE_BIN" ]; then
        say "no $EDGE_BIN: nothing starts it; changing nothing"
        return 0
    fi
    if [ ! -r "$EDGE_BIN" ]; then
        say "WARNING: cannot read $EDGE_BIN; changing nothing"
        return 0
    fi
    # The exported symbol's name is in the binary's dynamic string table; a
    # cfm-edge that does not export it carries that string nowhere.
    grep -qaF "$symbol" "$EDGE_BIN"
    rc=$?
    case $rc in
        0)
            [ "$mode" = status ] && say "$EDGE_BIN has $symbol: $dropin is understood"
            return 0
            ;;
        1) ;;
        *)
            say "WARNING: cannot read $EDGE_BIN (grep exit $rc); changing nothing"
            return 0
            ;;
    esac

    aside="$dropin.disabled"
    # never over an earlier one (a second downgrade keeps both)
    [ -e "$aside" ] && aside="$dropin.disabled.$(date +%Y%m%d%H%M%S)"
    if [ "$mode" = status ]; then
        say "$EDGE_BIN lacks $symbol: prestart/deploy would move $dropin to $aside"
        return 0
    fi
    back="$cmd on" off="$cmd off"
    who="the Lua"
    [ "$directive" = cfm_geo_table ] && who="the daemon"
    [ "$directive" = cfm_fp ] && who="nothing" back="put it back" off="rm $dropin"
    # the geo table's `on` lets it decide too; the file had a step back
    if [ "$directive" = cfm_geo_table ] && ! grep -q '^[[:space:]]*map .*cfm_geo_native' "$dropin" 2>/dev/null; then
        back="$back, then $cmd native off"
    fi
    if mv -f "$dropin" "$aside" 2>/dev/null; then
        say "WARNING: $EDGE_BIN lacks $symbol (too old for CFM's $directive): moved $dropin to $aside; $who does its work ($back, once cfm-edge has it again)"
        command -v logger >/dev/null 2>&1 &&
            logger -t cfm "$TAG: moved $dropin aside ($EDGE_BIN lacks $symbol)" 2>/dev/null
    else
        say "WARNING: $EDGE_BIN lacks $symbol and $dropin could not be moved aside: the edge's config test will FAIL; run $off"
    fi
    return 0
}

guard "${CFM_WAF_DROPIN:-/etc/cfm-edge/cfm-waf.conf}" cfm_waf_rules cfm_waf_v1 "cfm edge waf"
guard "${CFM_GEO_DROPIN:-/etc/cfm-edge/cfm-geo.conf}" cfm_geo_table cfm_native_status_v1 "cfm edge geo"
guard "${CFM_TABLES_DROPIN:-/etc/cfm-edge/cfm-tables.conf}" cfm_tables cfm_tables_ban_v1 "cfm edge tables"
guard "${CFM_FP_DROPIN:-/etc/cfm-edge/cfm-fp.conf}" cfm_fp ngx_ssl_cfm_client_hello_hook ""
exit 0
