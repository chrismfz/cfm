#!/bin/sh
# cfm-edge-certs-guard.sh — keep a `serve=` the edge binary cannot read out of
# the native certificate store's drop-in (docs/ssl-collector.md, "Phase 3b").
#
# `cfm edge certs serve on` writes `serve=on` into the `cfm_certs_shadow` line
# of /etc/cfm-edge/cfm-certs.conf. Only a cfm-edge that exports
# cfm_certs_serve_v1 (cfm-edge #75, 2026-12-18) knows that parameter; an older
# one refuses the whole config. A downgrade of cfm-edge would then leave the
# edge DOWN at its next cold start (and every reload failing). This script
# removes every `serve=` from that line when the installed binary lacks the
# symbol, so the store goes back to shadow (serving nothing) instead.
#
# Usage: cfm-edge-certs-guard.sh prestart|deploy|status
#   prestart  before every start of the edge (cfm-edge-listen-v6.service runs
#             it first, before its own config test)
#   deploy    once from the package deploy, before the edge config is tested
#   status    say what it would do, change nothing
#
# It never adds anything and never touches a drop-in without `serve=`. It
# changes nothing when it cannot tell (no binary, an unreadable binary or
# drop-in): an unknown is not a decision. It always exits 0.
#
# Test seams: CFM_CERTS_DROPIN, CFM_EDGE_BIN.

set -u

DROPIN=${CFM_CERTS_DROPIN:-/etc/cfm-edge/cfm-certs.conf}
EDGE_BIN=${CFM_EDGE_BIN:-/usr/sbin/cfm-edge}
SYMBOL=cfm_certs_serve_v1
TAG="CFM edge certs guard"

say() { echo "$TAG: $*"; }

mode=${1:-status}
case $mode in
    prestart|deploy|status) ;;
    *)
        echo "Usage: $0 prestart|deploy|status" >&2
        exit 0
        ;;
esac

[ -e "$DROPIN" ] || exit 0
if [ ! -r "$DROPIN" ]; then
    say "WARNING: cannot read $DROPIN; changing nothing"
    exit 0
fi

# the directive line(s) carrying a serve= parameter
if ! grep -Eq '^[[:space:]]*cfm_certs_shadow[[:space:]].*[[:space:]]serve=' "$DROPIN"; then
    [ "$mode" = status ] && say "no serve= in $DROPIN: nothing to guard"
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
# older cfm-edge carries that string at all.
grep -qaF "$SYMBOL" "$EDGE_BIN"
rc=$?
case $rc in
    0)
        [ "$mode" = status ] && say "$EDGE_BIN has $SYMBOL: serve= in $DROPIN is understood"
        exit 0
        ;;
    1) ;;
    *)
        say "WARNING: cannot read $EDGE_BIN (grep exit $rc); changing nothing"
        exit 0
        ;;
esac

if [ "$mode" = status ]; then
    say "$EDGE_BIN lacks $SYMBOL: prestart/deploy would remove serve= from $DROPIN"
    exit 0
fi

dir=$(dirname "$DROPIN")
tmp=$(mktemp "$dir/.cfm-certs.conf.guard.XXXXXX" 2>/dev/null) || {
    say "WARNING: $EDGE_BIN lacks $SYMBOL but $dir is not writable: $DROPIN keeps serve= and the edge's config test will FAIL; remove it by hand"
    exit 0
}
# Every serve=<anything> on the directive line; the rest of the file as it is.
if sed -E '/^[[:space:]]*cfm_certs_shadow[[:space:]]/ s/[[:space:]]+serve=[^[:space:];]*//g' "$DROPIN" >"$tmp" &&
    chmod --reference="$DROPIN" "$tmp" 2>/dev/null &&
    mv -f "$tmp" "$DROPIN"; then
    say "WARNING: $EDGE_BIN lacks $SYMBOL (a cfm-edge older than 2026-12-18): removed serve= from $DROPIN, the certificate store is back to shadow and serves nothing"
    command -v logger >/dev/null 2>&1 &&
        logger -t cfm "$TAG: removed serve= from $DROPIN ($EDGE_BIN lacks $SYMBOL)" 2>/dev/null
else
    rm -f "$tmp" 2>/dev/null
    say "WARNING: $EDGE_BIN lacks $SYMBOL and $DROPIN could not be rewritten: it keeps serve= and the edge's config test will FAIL; remove it by hand"
fi
exit 0
