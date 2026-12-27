#!/bin/sh
# cfm-lua-certs-settle.sh: after a package upgrade, the end of the Lua
# certificate store's file (docs/ssl-collector.md, "Phase 4c, step C").
#
# This CFM's edge config takes its certificates from cfm-edge's own store and
# the package has no sslcollector.lua. A node that comes from an older CFM gets
# that config from package-proxy-config-deploy.sh. If the deploy was refused,
# the old config is still live and loads the file the package manager has just
# erased: from the edge's next reload every site would get the self-signed
# certificate. The rpm's pre / the deb's preinst kept a copy for that case.
#
#   the live config does not load it (every normal upgrade): remove the copy;
#   it does: put the file back, and say what to do.
#
# Run where the old package's files are already gone: the rpm's triggerpostun, the
# deb's postinst (before its edge reload). Never fails the upgrade.
set -u

etc="${1:-/etc/cfm-edge}"
lua="${2:-/var/lib/cfm/lua}/sslcollector.lua"
kept="${3:-/var/lib/cfm/sslcollector.lua.kept}"

# A file that cannot be read counts as one that loads it.
uses=no
for f in "$etc/nginx.conf" "$etc/cfm-panel-listeners.conf"; do
    [ -f "$f" ] || continue
    rc=0
    grep -qE '^[^#]*["'\'']sslcollector["'\'']' "$f" || rc=$?
    [ "$rc" -eq 1 ] || uses=yes
done

if [ "$uses" = no ]; then
    rm -f "$kept" "$lua"
    exit 0
fi

state="put back"
reload="&& systemctl reload cfm-edge"
if [ -e "$lua" ]; then
    state="still there"
elif ! { cp "$kept" "$lua.new" && chown root:cfm "$lua.new" \
        && chmod 0640 "$lua.new" && mv -f "$lua.new" "$lua"; }; then
    state="MISSING, and could not be put back from $kept: do NOT reload or restart the edge yet"
    reload=""
fi
echo "################################################################"
echo "WARNING: CFM: the edge still has an OLD config, which loads CFM's Lua certificate store."
echo "WARNING: this CFM's config was not deployed: the CFM proxy config lines above say why."
echo "WARNING: the file it needs, $lua, is $state."
echo "WARNING: fix what they name, then run:"
echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh $reload"
[ -n "$reload" ] || echo "WARNING: and reload the edge only when its summary says 'config deployed' (it exits 0 either way)."
echo "################################################################"
exit 0
