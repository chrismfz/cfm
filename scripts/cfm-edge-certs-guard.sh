#!/bin/sh
# cfm-edge-certs-guard.sh — keep a `serve=` the edge binary cannot read out of
# the native certificate store's drop-in (docs/ssl-collector.md, "Phase 3b").
#
# `cfm edge certs serve on` writes `serve=on` into the `cfm_certs_shadow` line
# of /etc/cfm-edge/cfm-certs.conf. Only a cfm-edge that exports
# cfm_certs_serve_v1 (cfm-edge #75, 2026-12-18) knows that parameter; an older
# one refuses the whole config. A downgrade of cfm-edge would then leave the
# edge DOWN at its next cold start (and every reload failing). This script
# removes every `serve=` outside a comment, on any line (a statement nginx
# reads over two lines too), when the installed binary lacks the symbol, so
# the store goes back to shadow (serving nothing) instead. internal/edgecerts
# StripServe does the same in Go (TestGuardScriptMatchesStripServe).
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
# a symlinked drop-in: edit its target (a rename would replace the link)
if [ -L "$DROPIN" ]; then
    target=$(readlink -f "$DROPIN" 2>/dev/null) || target=""
    if [ -z "$target" ] || [ ! -e "$target" ]; then
        say "WARNING: $DROPIN is a dangling symlink; changing nothing"
        exit 0
    fi
    DROPIN=$target
fi
if [ ! -r "$DROPIN" ]; then
    say "WARNING: cannot read $DROPIN; changing nothing"
    exit 0
fi

# The code part of a line is what comes before nginx's comment: a '#' that
# begins a token (the first byte, or after a space or tab; one inside a token
# is part of it). A serve= there follows a space or tab, or starts the line.
# Bytes, not characters: LC_ALL=C (gawk in a UTF-8 locale stops a [^...] at
# an invalid byte and rewrites one in a comment).
# shellcheck disable=SC2016
AWK_SPLIT='function cut(c,   i) { if (substr(c, 1, 1) == "#") return 1
                                  i = match(c, /[ \t]#/); return i ? i + 1 : 0 }'
# shellcheck disable=SC2016
AWK_HAS=$AWK_SPLIT'
        { c = $0; i = cut(c); if (i) c = substr(c, 1, i - 1)
          if (c ~ /[ \t]serve=/ || c ~ /^serve=/) f = 1 }
        END { exit f ? 0 : 1 }'
# shellcheck disable=SC2016
AWK_STRIP=$AWK_SPLIT'
          { c = $0; m = ""; i = cut(c); if (i) { m = substr(c, i); c = substr(c, 1, i - 1) }
            gsub(/[ \t]+serve=[^ \t;]*/, "", c); sub(/^serve=[^ \t;]*/, "", c)
            print c m }'

if ! LC_ALL=C awk "$AWK_HAS" "$DROPIN"; then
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
# Every serve=<anything> outside a comment; the rest of the file as it is.
if LC_ALL=C awk "$AWK_STRIP" "$DROPIN" >"$tmp" &&
    chmod --reference="$DROPIN" "$tmp" 2>/dev/null &&
    { chown --reference="$DROPIN" "$tmp" 2>/dev/null || :; } &&
    mv -f "$tmp" "$DROPIN"; then
    say "WARNING: $EDGE_BIN lacks $SYMBOL (a cfm-edge older than 2026-12-18): removed serve= from $DROPIN, the certificate store is back to shadow and serves nothing"
    command -v logger >/dev/null 2>&1 &&
        logger -t cfm "$TAG: removed serve= from $DROPIN ($EDGE_BIN lacks $SYMBOL)" 2>/dev/null
else
    rm -f "$tmp" 2>/dev/null
    say "WARNING: $EDGE_BIN lacks $SYMBOL and $DROPIN could not be rewritten: it keeps serve= and the edge's config test will FAIL; remove it by hand"
fi
exit 0
