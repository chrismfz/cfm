#!/bin/sh
# cfm-edge-certs-guard.sh — keep a `serve=`, `blob=`, `parse=`, `callback=`,
# `alone=` or `own=` the edge binary cannot read out of the native certificate store's drop-in
# (docs/ssl-collector.md, "Phase 3b", "Phase 3c", "parse=", "Phase 4a",
# "Phase 4b" and "Phase 4c"). blob= (cfm edge certs blob on), parse= (cfm edge certs parse
# on), callback= (cfm edge certs native on), alone= (cfm edge certs alone on)
# and own= (cfm edge certs own on) are each judged on their own symbol,
# cfm_certs_blob_v1, cfm_certs_parse_v1, cfm_certs_callback_v1,
# cfm_certs_alone_v1 and cfm_certs_own_v1, the same way as serve= below.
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
# It never adds anything and never touches a drop-in without `serve=`,
# `blob=`, `parse=`, `callback=`, `alone=` or `own=`. It
# changes nothing when it cannot tell (no binary, an unreadable binary or
# drop-in): an unknown is not a decision. It always exits 0.
#
# Test seams: CFM_CERTS_DROPIN, CFM_EDGE_BIN.

set -u

DROPIN=${CFM_CERTS_DROPIN:-/etc/cfm-edge/cfm-certs.conf}
EDGE_BIN=${CFM_EDGE_BIN:-/usr/sbin/cfm-edge}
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
# is part of it). An option there follows a space or tab, or starts the line.
# Bytes, not characters: LC_ALL=C (gawk in a UTF-8 locale stops a [^...] at
# an invalid byte and rewrites one in a comment). The option (serve, blob,
# parse, callback, alone, own) comes in as awk's `o`.
# shellcheck disable=SC2016
AWK_SPLIT='function cut(c,   i) { if (substr(c, 1, 1) == "#") return 1
                                  i = match(c, /[ \t]#/); return i ? i + 1 : 0 }'
# shellcheck disable=SC2016
AWK_HAS=$AWK_SPLIT'
        { c = $0; i = cut(c); if (i) c = substr(c, 1, i - 1)
          if (c ~ ("[ \t]" o "=") || c ~ ("^" o "=")) f = 1 }
        END { exit f ? 0 : 1 }'
# shellcheck disable=SC2016
AWK_STRIP=$AWK_SPLIT'
          { c = $0; m = ""; i = cut(c); if (i) { m = substr(c, i); c = substr(c, 1, i - 1) }
            gsub("[ \t]+" o "=[^ \t;]*", "", c); sub("^" o "=[^ \t;]*", "", c)
            print c m }'

# guard_one <option> <symbol> <since> <what the store does without it>:
# each option judged on its own symbol (internal/edgecerts SymbolOf)
guard_one() {
    opt=$1
    SYMBOL=$2
    since=$3
    what=$4
    if ! LC_ALL=C awk -v o="$opt" "$AWK_HAS" "$DROPIN"; then
        [ "$mode" = status ] && say "no $opt= in $DROPIN: nothing to guard"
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
    # The exported symbol's name is in the binary's dynamic string table; no
    # older cfm-edge carries that string at all.
    grep -qaF "$SYMBOL" "$EDGE_BIN"
    rc=$?
    case $rc in
        0)
            [ "$mode" = status ] && say "$EDGE_BIN has $SYMBOL: $opt= in $DROPIN is understood"
            return 0
            ;;
        1) ;;
        *)
            say "WARNING: cannot read $EDGE_BIN (grep exit $rc); changing nothing"
            return 0
            ;;
    esac

    if [ "$mode" = status ]; then
        say "$EDGE_BIN lacks $SYMBOL: prestart/deploy would remove $opt= from $DROPIN"
        return 0
    fi

    dir=$(dirname "$DROPIN")
    tmp=$(mktemp "$dir/.cfm-certs.conf.guard.XXXXXX" 2>/dev/null) || {
        say "WARNING: $EDGE_BIN lacks $SYMBOL but $dir is not writable: $DROPIN keeps $opt= and the edge's config test will FAIL; remove it by hand"
        return 0
    }
    # Every <opt>=<anything> outside a comment; the rest of the file as it is.
    if LC_ALL=C awk -v o="$opt" "$AWK_STRIP" "$DROPIN" >"$tmp" &&
        chmod --reference="$DROPIN" "$tmp" 2>/dev/null &&
        { chown --reference="$DROPIN" "$tmp" 2>/dev/null || :; } &&
        mv -f "$tmp" "$DROPIN"; then
        say "WARNING: $EDGE_BIN lacks $SYMBOL (a cfm-edge older than $since): removed $opt= from $DROPIN, $what"
        command -v logger >/dev/null 2>&1 &&
            logger -t cfm "$TAG: removed $opt= from $DROPIN ($EDGE_BIN lacks $SYMBOL)" 2>/dev/null
    else
        rm -f "$tmp" 2>/dev/null
        say "WARNING: $EDGE_BIN lacks $SYMBOL and $DROPIN could not be rewritten: it keeps $opt= and the edge's config test will FAIL; remove it by hand"
    fi
    return 0
}

guard_one serve cfm_certs_serve_v1 "2026-12-18" "the certificate store is back to shadow and serves nothing"
guard_one blob cfm_certs_blob_v1 "its phase 3c step 3" "the store loads by parsing the file again"
guard_one parse cfm_certs_parse_v1 "2026-12-21 (parse=, cfm-edge #96)" "the store checks a PEM's shape only again"
guard_one callback cfm_certs_callback_v1 "2026-12-22 (callback=, cfm-edge #105)" "the edge's Lua answers every handshake again"
guard_one alone cfm_certs_alone_v1 "its phase 4b" "the edge's Lua keeps its certificate store loaded again"
guard_one own cfm_certs_own_v1 "its phase 4c" "the edge's Lua callback answers what the native one passes again"
exit 0
