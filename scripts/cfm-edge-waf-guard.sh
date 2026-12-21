#!/bin/sh
# cfm-edge-waf-guard.sh — keep a `cfm_waf_rules` drop-in away from a cfm-edge
# that has no native WAF engine (cfm-edge NATIVE-WAF.md, "Compatibility").
#
# `cfm edge waf on` writes /etc/cfm-edge/cfm-waf.conf, which cfm-edge.conf
# includes as cfm-waf.con[f]. Only a cfm-edge that exports cfm_waf_v1 knows
# the directive; an older one refuses the whole config, so a downgrade of
# cfm-edge would leave the edge DOWN at its next cold start (and every reload
# failing). When the installed binary lacks the symbol, this script moves the
# drop-in aside (cfm-waf.conf.disabled, which the glob does not match), so the
# edge starts without the engine; every rule then stays with its Lua twin, as
# it does without the drop-in. `cfm edge waf on` puts it back once cfm-edge
# has the engine again.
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
# Test seams: CFM_WAF_DROPIN, CFM_EDGE_BIN.

set -u

DROPIN=${CFM_WAF_DROPIN:-/etc/cfm-edge/cfm-waf.conf}
EDGE_BIN=${CFM_EDGE_BIN:-/usr/sbin/cfm-edge}
SYMBOL=cfm_waf_v1
TAG="CFM edge native WAF guard"

say() { echo "$TAG: $*"; }

mode=${1:-status}
case $mode in
    prestart|deploy|status) ;;
    *)
        echo "Usage: $0 prestart|deploy|status" >&2
        exit 0
        ;;
esac

[ -e "$DROPIN" ] || [ -L "$DROPIN" ] || exit 0
if [ ! -r "$DROPIN" ]; then
    say "WARNING: cannot read $DROPIN; changing nothing"
    exit 0
fi
# The directive outside a comment (nginx's: a '#' that begins a token).
if ! LC_ALL=C awk '{ c = $0; i = match(c, /(^|[ \t])#/); if (i) c = substr(c, 1, i - 1)
                     if (c ~ /(^|[ \t;])cfm_waf_rules([ \t]|$)/) f = 1 }
                   END { exit f ? 0 : 1 }' "$DROPIN"; then
    [ "$mode" = status ] && say "no cfm_waf_rules in $DROPIN: nothing to guard"
    exit 0
fi
if [ ! -e "$EDGE_BIN" ]; then
    say "no $EDGE_BIN: nothing starts it; changing nothing"
    exit 0
fi
if [ ! -r "$EDGE_BIN" ]; then
    say "WARNING: cannot read $EDGE_BIN; changing nothing"
    exit 0
fi
# The exported symbol's name is in the binary's dynamic string table; no
# cfm-edge without the engine carries that string at all.
grep -qaF "$SYMBOL" "$EDGE_BIN"
rc=$?
case $rc in
    0)
        [ "$mode" = status ] && say "$EDGE_BIN has $SYMBOL: $DROPIN is understood"
        exit 0
        ;;
    1) ;;
    *)
        say "WARNING: cannot read $EDGE_BIN (grep exit $rc); changing nothing"
        exit 0
        ;;
esac

aside="$DROPIN.disabled"
# never over an earlier one (a second downgrade keeps both)
[ -e "$aside" ] && aside="$DROPIN.disabled.$(date +%Y%m%d%H%M%S)"
if [ "$mode" = status ]; then
    say "$EDGE_BIN lacks $SYMBOL: prestart/deploy would move $DROPIN to $aside"
    exit 0
fi
if mv -f "$DROPIN" "$aside" 2>/dev/null; then
    say "WARNING: $EDGE_BIN lacks $SYMBOL (a cfm-edge without the native WAF engine): moved $DROPIN to $aside; every rule stays with its Lua twin (cfm edge waf on, once cfm-edge has the engine again)"
    command -v logger >/dev/null 2>&1 &&
        logger -t cfm "$TAG: moved $DROPIN aside ($EDGE_BIN lacks $SYMBOL)" 2>/dev/null
else
    say "WARNING: $EDGE_BIN lacks $SYMBOL and $DROPIN could not be moved aside: the edge's config test will FAIL; run cfm edge waf off"
fi
exit 0
