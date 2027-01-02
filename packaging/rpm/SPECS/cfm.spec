# Date of the top %%changelog entry = the build date, like Version. `make rpm`
# passes it (Version's own date); a bare rpmbuild falls back to today. It must
# never be a fixed date: EL10 rpmbuild derives SOURCE_DATE_EPOCH from the
# newest %%changelog entry and clamps every packaged file's mtime to it, so a
# hand-written entry from May 04 2026 made every file changed since then read
# "May 4" in every later package. (`make rpm` also exports SOURCE_DATE_EPOCH
# itself, so the clamp lands on the build time, not on midnight of the build
# date.) That entry must stay FIRST: add hand-written entries below it, never
# above — check_rpm_spec_macros.sh enforces it.
%{!?cfm_changelog_date:%global cfm_changelog_date %(LC_ALL=C date -u +"%%a %%b %%d %%Y")}
# Version and Release come from `make rpm` the same way, so a build never edits
# this tracked file; a bare rpmbuild gets today and release 1.
%{!?cfm_version:%global cfm_version %(date -u +"%%Y.%%m.%%d")}
%{!?cfm_release:%global cfm_release 1}

Name:           cfm
Version:        %{cfm_version}
Release:        %{cfm_release}%{?dist}
Summary:        Local nftables manager (block/allow with TTL), plus simple list/unlist/flush
License:        FSL-1.1-ALv2 AND GPL-2.0-only AND Unicode-3.0
URL:            https://nixpal.com
BuildArch:      x86_64
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd
Requires(pre): shadow-utils
# The edge's Lua has cfm-edge check the clearance cookie and nothing behind it: over
# an older cfm-edge whoever solves the challenge meets it again. The build of
# 2026-12-27 has that, $cfm_syn, and the certificate store (own=on) the edge config
# needs. The one after 2026-12-28 has cfm_tables with its spare= (the edge bans and the
# other lists of the daemon). The one after 2026-12-29 19:00 has cfm_throttle and
# cfm_cache_hide_consent, which the edge config needs too. The first with cfm_log (built after 2026-12-30 13:10 UTC) sends the daemon the line of
# each request: over an older one the daemon hears of none. The one
# after 2026-12-30 17:00 UTC hands over every upload for its scan that nobody waits for, and the one after
# 19:00 UTC takes a node's own WAF settings (engine 22). Its verdict on a request is the only one. The one after 22:35 UTC
# has cfm_waf_excludes, the one after 2026-12-31 00:38 UTC cfm_flow front, and the one after 13:11 UTC that day cfm_http3 and cfm_ask, which
# the edge config needs. The one after 13:32 UTC has the WAF's engine 23, which five of the rules need, the one after 16:05 UTC cfm_post, which the
# edge config needs, and the one after 17:45 UTC engine 24, which reads what a rule does on one site, the one after
# 19:13 UTC cfm_middle, the one after 20:11 UTC cfm_origin, the one after 21:36 UTC cfm_node,
# the one after 2027-01-01 12:23 UTC cfm_stats, and the one after 15:25 UTC that day $cfm_tls_stamp, which the edge config needs,
# the one after 2027-01-02 00:20 UTC cfm_flow panel, and the one after 08:30 UTC that day cfm_flow solved, which the panel ports' listeners need,
# the one after 10:22 UTC the WAF's settings in edge-node.policy, without which it leaves every request to the Lua,
# and the one after 12:00 UTC the page native-stats, without which edge_health reads nothing of it. Only where
# cfm-edge is installed; dnf then upgrades both together.
Conflicts: cfm-edge < 1.31.11-20270102.120000
# In one transaction cfm-edge goes first: %%post's config deploy looks at the
# installed binary, and nothing runs it again after a refusal.
OrderWithRequires: cfm-edge

%description
cfm: local nftables manager (block/allow with optional TTL), plus simple list/unlist/flush.

%pre
# cfm-lua-certs-keep: begin (the same text in the rpm's pre and the deb's
# preinst; check_package_lua_delivery.sh pins and runs it)
# This version has no Lua certificate store (sslcollector.lua): its edge config
# uses cfm-edge's own. A node from an older CFM gets that config later in this
# upgrade. In case the deploy is refused, keep a copy of the file its live
# config loads, before the package manager erases it:
# cfm-lua-certs-settle.sh puts it back then, and removes the copy otherwise.
cfm_lua_certs_keep() {
    lck_etc="${1:-/etc/cfm-edge}"
    lck_lua="${2:-/var/lib/cfm/lua}/sslcollector.lua"
    lck_kept="${3:-/var/lib/cfm/sslcollector.lua.kept}"
    [ -f "$lck_lua" ] && [ -f "$lck_etc/nginx.conf" ] || return 0
    if ! { cp -p "$lck_lua" "$lck_kept.new" && mv -f "$lck_kept.new" "$lck_kept"; }; then
        rm -f "$lck_kept.new"
        echo "cfm: WARNING: could not keep a copy of $lck_lua" >&2
    fi
}
cfm_lua_certs_keep
# cfm-lua-certs-keep: end

# ---------------------------------------------------------------------------
# cfm system user and group
#
# The cfm group is used by the edge, cfm-edge (SSLCollector unix socket, cfm_token.lua).
# The cfm user is the identity the edge workers run under.
# getent guards make the calls idempotent across installs and upgrades.
# ---------------------------------------------------------------------------
if ! getent group cfm >/dev/null 2>&1; then
    groupadd --system cfm
fi

if ! getent passwd cfm >/dev/null 2>&1; then
    useradd \
        --system \
        --gid cfm \
        --no-create-home \
        --home-dir /var/lib/cfm \
        --shell /sbin/nologin \
        -c "CFM service account" \
        cfm
fi

%prep
# nothing

%build
# nothing

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}

if [ -d "%{pkgroot}/usr" ]; then
  cp -a "%{pkgroot}/usr" "%{buildroot}/"
fi
if [ -d "%{pkgroot}/etc" ]; then
  cp -a "%{pkgroot}/etc" "%{buildroot}/"
fi
if [ -d "%{pkgroot}/var" ]; then
  cp -a "%{pkgroot}/var" "%{buildroot}/"
fi

# detectors.conf overlay directory: shipped EMPTY (package never installs
# files into it) so per-host overrides in it survive upgrades while the base
# detectors.conf conffile stays pristine and updateable.
mkdir -p %{buildroot}/etc/cfm/detectors.d

# /var/log/cfm: the unit's StandardOutput=append:/var/log/cfm/... is opened
# BEFORE systemd creates LogsDirectory=, so without this directory the daemon
# never starts (209/STDOUT on every restart; a fresh node, 2026-11-26). The
# package owns it, with the unit's LogsDirectoryMode.
install -d -m 0700 %{buildroot}/var/log/cfm


# ensure canonical shared assets are always shipped, even if %%{pkgroot} staging omitted them
mkdir -p "%{buildroot}%{_datadir}/cfm"
if [ -d "%{projectroot}/configs" ]; then
  rm -rf "%{buildroot}%{_datadir}/cfm/configs"
  cp -a "%{projectroot}/configs" "%{buildroot}%{_datadir}/cfm/configs"
  # Lua modules belong in /var/lib/cfm/lua/ ONLY. This cp is unfiltered, so it
  # would otherwise ship ~900 KB of every module a second time here - and
  # resurrect the source tree the removed post-scriptlet sync loop copied from.
  # The Makefile's own PKGROOT staging already excludes lua/; match it.
  rm -rf "%{buildroot}%{_datadir}/cfm/configs/lua"
fi
if [ -d "%{projectroot}/scripts" ]; then
  rm -rf "%{buildroot}%{_datadir}/cfm/scripts"
  cp -a "%{projectroot}/scripts" "%{buildroot}%{_datadir}/cfm/scripts"
  # A Python bytecode cache in the source tree is a build-host artifact.
  find "%{buildroot}%{_datadir}/cfm/scripts" -name __pycache__ -type d -prune -exec rm -rf {} +
fi
# canonicalize Lua runtime payload permissions in the package payload itself
if [ -d "%{buildroot}/var/lib/cfm/lua" ]; then
  chmod 0750 "%{buildroot}/var/lib/cfm/lua"
  find "%{buildroot}/var/lib/cfm/lua" -type f -exec chmod 0640 {} +
fi

if [ -f "%{buildroot}/lib/systemd/system/cfm.service" ]; then
  mkdir -p "%{buildroot}%{_unitdir}"
  mv "%{buildroot}/lib/systemd/system/cfm.service" "%{buildroot}%{_unitdir}/"
  rm -rf "%{buildroot}/lib/systemd"
fi

# The .deb's copy of the license files (usr/share/doc/cfm) comes along when the
# deb and rpm share one staged pkgroot (make release builds both). The rpm
# ships them under usr/share/licenses/cfm only, so drop that copy here: an
# installed file the files list does not name fails the build.
rm -rf "%{buildroot}/usr/share/doc/cfm"
install -Dm644 %{projectroot}/LICENSE %{buildroot}/usr/share/licenses/cfm/LICENSE
install -Dm644 %{projectroot}/NOTICE %{buildroot}/usr/share/licenses/cfm/NOTICE
install -Dm644 %{projectroot}/LICENSES/GPL-2.0-only.txt %{buildroot}/usr/share/licenses/cfm/GPL-2.0-only.txt
install -Dm644 %{projectroot}/LICENSES/Unicode-3.0.txt %{buildroot}/usr/share/licenses/cfm/Unicode-3.0.txt



%files
%license /usr/share/licenses/cfm/LICENSE
%license /usr/share/licenses/cfm/NOTICE
%license /usr/share/licenses/cfm/GPL-2.0-only.txt
%license /usr/share/licenses/cfm/Unicode-3.0.txt
%{_bindir}/cfm
%{_unitdir}/cfm.service
%attr(0700,root,root) %dir /etc/cfm
%attr(0700,root,root) %dir /etc/cfm/detectors.d
%config(noreplace) /etc/cfm/cfm.conf
%config(noreplace) /etc/cfm/detectors.conf
%attr(0600,root,root) %config(noreplace) /etc/cfm/kernsec.conf
%attr(0600,root,root) %config(noreplace) /etc/cfm/lsm.conf
%config(noreplace) /etc/cfm/webdetector_malpaths.txt
%config(noreplace) /etc/cfm/webdetector_challenge_exclude.txt
%config(noreplace) /etc/cfm/notify.conf
%config(noreplace) /etc/cfm/cfm.allow
%config(noreplace) /etc/cfm/cfm.deny
%config(noreplace) /etc/cfm/cfm.blocklists
%config(noreplace) /etc/cfm/cfm.ignore
%attr(0600,root,root) %config(noreplace) /etc/cfm/cfm.dnat_bypass
%attr(0600,root,root) %config(noreplace) /etc/cfm/cfm.dnat_cpanel_bypass
%config(noreplace) /etc/cfm/cfm.dyndns
%config(noreplace) /etc/cfm/cfm-admin.htpasswd

%dir /var/lib/cfm
%dir %attr(0700,root,root) /var/log/cfm
%dir %attr(0750,root,cfm) /var/lib/cfm/lua
%attr(0640,root,cfm) /var/lib/cfm/lua/*

# shared examples (always overwritten on upgrade)
%dir %{_datadir}/cfm
%dir %{_datadir}/cfm/configs
%{_datadir}/cfm/configs/*
%dir %{_datadir}/cfm/scripts
%{_datadir}/cfm/scripts/*
%dir %{_datadir}/cfm/plugins
%{_datadir}/cfm/plugins/*


%post

# /etc/cfm holds bypass lists, kernsec.conf, lsm.conf and other root-only
# config. Force 0700 on upgrade so existing 0755 installs get tightened.
# Files needing non-root read access live in /var/lib/cfm/ instead.
[ -d /etc/cfm ] && chmod 0700 /etc/cfm || true

# kernsec.conf may reveal host hardening exceptions. Tighten only by
# removing group/other bits so upgrades do not loosen operator-chosen owner
# bits (for example 0400 stays 0400).
[ -f /etc/cfm/kernsec.conf ] && chmod go-rwx /etc/cfm/kernsec.conf || true

# lsm.conf discloses which BPF LSM policies are active on the host;
# same lock-down as kernsec.conf.
[ -f /etc/cfm/lsm.conf ] && chmod go-rwx /etc/cfm/lsm.conf || true

# Per-server API/MaxMind secrets overlay. Seed an editable 0600 template on
# first install only; never overwrite an operator's existing file. It is not
# tracked by rpm (created here, not in the file manifest), so upgrades leave it.
if [ ! -e /etc/cfm/cfm.api.conf ] && [ -f /usr/share/cfm/configs/cfm.api.conf.example ]; then
    # Seeding is a convenience, never fatal — keep the scriptlet going regardless
    # (parity with the deb postinst, which runs under set -e).
    cp -p /usr/share/cfm/configs/cfm.api.conf.example /etc/cfm/cfm.api.conf 2>/dev/null || true
    chmod 0600 /etc/cfm/cfm.api.conf 2>/dev/null || true
fi

# shared Lua runtime dir (root writable, cfm readable)
mkdir -p /var/lib/cfm/lua
chown root:cfm /var/lib/cfm/lua
chmod 0750 /var/lib/cfm/lua
find /var/lib/cfm/lua -type f -exec chown root:cfm {} + || true
find /var/lib/cfm/lua -type f -exec chmod 0640 {} + || true


# NOTE: Lua modules are delivered by the PACKAGE MANAGER, not by this script.
# The package installs them straight to /var/lib/cfm/lua/ and owns every one,
# so an upgrade installs new modules, refreshes changed ones and REMOVES
# modules the new version dropped - all of it before this script runs.
#
# A hand-rolled "seed/refresh" loop used to live here, copying from
# /usr/share/cfm/configs/lua over the files the package had just installed. It
# behaved differently per packaging, and was useless in both:
#   - deb: that source was never shipped, so the loop only ever fell through to
#     "WARNING: packaged lua source path missing" on every install and upgrade,
#     about a path that is not supposed to exist.
#   - rpm: the source WAS shipped (this spec's install section copied the whole
#     configs/ tree unfiltered, so every module rode along a second time), and
#     the loop re-copied ~900 KB over byte-identical files and rewrote a stamp
#     each run. Its headline policy - "locally modified -> backup and
#     force-refresh" - could never fire on an upgrade anyway: rpm replaces
#     /var/lib/cfm/lua/* BEFORE this scriptlet runs, so by the time it compares
#     hashes the operator edit is already gone and the hashes already match.
# Removed 2026-09-22; the rpm no longer ships the duplicate source tree either.
#
# A hand-edit under /var/lib/cfm/lua/ IS overwritten on upgrade with no backup.
# That was always true - the loop never actually changed it. These are code
# files, deliberately NOT marked as config (%%config(noreplace) would keep the
# operator's edit and drop the new module beside it as .rpmnew, freezing
# security code at the operator version; plain %%config would save the edit as
# .rpmsave). `rpm -V cfm` / `dpkg --verify cfm` report such
# edits. Edit /etc/cfm/*, never /var/lib/cfm/lua/*.

# Retire the stamp directory the removed loop wrote into. The stamps are ours
# and nothing reads them now; on rpm hosts the directory is NOT empty (one
# .sha256 per module), so a bare rmdir would fail and orphan them forever.
rm -f /var/lib/cfm/lua/.packaged/*.sha256 2>/dev/null || true
rmdir /var/lib/cfm/lua/.packaged 2>/dev/null || true

# cPanel/WHM plugin: refresh the live plugin CODE on upgrade (non-disruptive;
# no install_plugin / cpsrvd restart). Acts only when cPanel
# is present and the plugin is already installed. Shared with the deb postinst via
# scripts/cpanel-plugin-refresh.sh so the two packaging scripts can't drift.
if [ -x /usr/share/cfm/scripts/cpanel-plugin-refresh.sh ]; then
    /usr/share/cfm/scripts/cpanel-plugin-refresh.sh || true
fi

# nginx temp dirs — must be owned by the cfm worker user
# (default nginx paths are root-owned; workers running as cfm can't write them)
for d in /var/lib/cfm/nginx/client_body_temp /var/lib/cfm/nginx/proxy_temp; do
    mkdir -p "$d"
    chown cfm:cfm "$d"
    chmod 700 "$d"
done

# Site Cache — provision the cache dirs BEFORE the deploy helper
# below runs the edge config test (`cfm-edge -t`): every proxy_cache_path dir must exist
# for the config test to pass (a missing /var/cache/nginx parent is an [emerg],
# so on a first install the packaged conf was silently not deployed). The
# helper also makes the parent traversable by the cfm workers and purges a
# cache tree they cannot use (left in another group by an older run); it is the ONE copy of this
# logic, shared with the deb postinst and both edge installers. Never fatal
# in this scriptlet.
if [ -x /usr/share/cfm/scripts/cfm-cache-dirs.sh ]; then
    /usr/share/cfm/scripts/cfm-cache-dirs.sh || echo "WARNING: CFM cache dir provisioning reported a problem (see above)"
else
    echo "WARNING: CFM cache dir helper missing: /usr/share/cfm/scripts/cfm-cache-dirs.sh"
fi

# Validate and deploy packaged edge configs for installed engines.
if [ -x /usr/share/cfm/scripts/package-proxy-config-deploy.sh ]; then
    /usr/share/cfm/scripts/package-proxy-config-deploy.sh || true
else
    echo "WARNING: CFM proxy config deploy helper missing: /usr/share/cfm/scripts/package-proxy-config-deploy.sh"
fi

# Reload edge proxies if they are currently active. We do this AFTER
# the cfm restart cycle below, not before — that way fresh edge
# workers run init_worker_by_lua against a cfm that is already up and
# has its socket + snapshot ready, instead of racing the restart and
# falling back through soft-start retries. We never enable or start a
# service here: hosts may run neither, only one, or both.

# Ensure correct SELinux context in case older versions used /lib path
[ -f /lib/systemd/system/cfm.service ] && \
  chcon -h system_u:object_r:systemd_unit_file_t:s0 /lib/systemd/system/cfm.service || true

systemctl daemon-reload || true

# Step 1: check if running
was_active=0
if systemctl is-active --quiet cfm.service; then
    echo "CFM is currently running — stopping..."
    was_active=1
    systemctl stop cfm.service || true
fi

# Step 2 used to run `cfm disable` here, which deletes the whole inet cfm
# table. Every TTL ban (autoblock, WAF, manual --ttl) lives only as a timed
# element in block_v4/block_v6 (cfm.deny holds the permanent ones), so each
# upgrade silently freed every banned attacker (2026-10-21). EnsureBase is
# idempotent and keeps the table, its sets and their elements, as on a deb
# upgrade, which never did this. The daemon also persists the TTL bans
# (/var/lib/cfm/ttlbans.json) for the cases that do empty the table: a
# reboot, `cfm reset`, `cfm disable`.

# Step 3: if it was running, start again
if [ "$was_active" -eq 1 ]; then
    echo "CFM was active — starting it again..."
    systemctl start cfm.service || true
else
    echo "CFM was not running — leaving stopped."
fi

# Step 4: now that cfm is back up (or staying down deliberately), reload
# the edge proxies so their workers re-init against the ready state.
# Short sleep gives cfm a moment to create /var/run/sslcollector.sock and
# rewrite /var/lib/cfm/sslcollector/dump.json with the correct 0640
# perms — both prerequisites for a clean init_worker_by_lua run.
if command -v systemctl >/dev/null 2>&1; then
    sleep 2
    # cfm-edge excludes nothing from the WAF until it has the daemon's list, which a node from before 2026-12-31
    # does not have yet: the daemon writes it within seconds of its start.
    for _ in $(seq 20); do
        [ -s /var/lib/cfm/waf-excludes.policy ] && break
        systemctl is-active --quiet cfm.service 2>/dev/null && systemctl is-active --quiet cfm-edge.service 2>/dev/null || break
        sleep 1
    done
    for svc in cfm-edge.service; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            echo "CFM: reloading $svc to apply updated config..."
            if ! systemctl reload "$svc"; then
                # Loud, and nothing else: a HUP to the master would hide a
                # unit that cannot reload (rigel, 2026-12-08: securetmp had
                # replaced /tmp under the unit's PrivateTmp, every reload
                # failed with status=226/NAMESPACE, and the edge ran the old
                # Lua for 8 hours). The upgrade itself stays a success.
                echo "################################################################"
                echo "WARNING: CFM: systemctl reload $svc FAILED."
                echo "WARNING: its workers still run the OLD config and the OLD CFM Lua."
                echo "WARNING: first test its config: $(basename "$svc" .service) -t"
                echo "WARNING: if that fails, fix the config and reload (a restart would"
                echo "WARNING: fail too and leave the edge down)."
                echo "WARNING: if it passes, the unit itself cannot reload (such as"
                echo "WARNING: status=226/NAMESPACE): restart it, a reload fails again:"
                echo "WARNING:     cfm edge off; systemctl restart $svc; cfm edge on"
                echo "WARNING: why: journalctl -u $svc -n 50"
                echo "WARNING: until then, cfm edge check warns (edge-reload-stale)."
                echo "################################################################"
            fi
        fi
    done
fi


%triggerpostun -- cfm
# Right after the old package's files are erased (that is after %%post): an
# sslcollector.lua its config still needs (the deploy was refused) goes back.
# Not in %%posttrans: cfm-edge's own, which restarts an edge upgraded in the same
# transaction, runs before ours.
if [ -x /usr/share/cfm/scripts/cfm-lua-certs-settle.sh ]; then
    /usr/share/cfm/scripts/cfm-lua-certs-settle.sh || true
fi

%preun
%systemd_preun cfm.service

%postun
# No restart here: %%post already stops and starts the daemon on an upgrade.
# %%systemd_postun_with_restart asked for a second one: on EL8 a try-restart
# right after %%post, on EL9/EL10 a needs-restart marker that systemd honours
# at the END of the transaction, after every %%posttrans. That second restart
# landed in the middle of cfm-edge's post-upgrade restart (rigel,
# 2026-11-23: the starting daemon put the panel DNAT back while the edge was
# being taken out of the path). This %%postun is the OLD package's on an
# upgrade, so the second restart stops from the upgrade after next.
%systemd_postun cfm.service
# Package removed, not upgraded ($1 is 0): drop the edge IPv6 listen guard and
# what it generated (docs/edge-ipv6.md), so a leftover IPv6 listen never
# outlives it. The edge picks the removal up at its next start or reload.
if [ "$1" -eq 0 ]; then
    rm -f /etc/systemd/system/cfm-edge-listen-v6.service \
    /etc/systemd/system/openresty.service.d/cfm-listen-v6.conf \
    /etc/systemd/system/angie.service.d/cfm-listen-v6.conf \
    /etc/systemd/system/cfm-edge.service.d/cfm-listen-v6.conf \
    /usr/local/openresty/nginx/conf/cfm-listen-v6-http.conf \
    /usr/local/openresty/nginx/conf/cfm-listen-v6-https.conf \
    /etc/angie/cfm-listen-v6-http.conf \
    /etc/angie/cfm-listen-v6-https.conf \
    /etc/cfm-edge/cfm-listen-v6-http.conf \
    /etc/cfm-edge/cfm-listen-v6-https.conf || true
    systemctl daemon-reload >/dev/null 2>&1 || true
fi

%changelog
* %{cfm_changelog_date} CFM Maintainers <maintainers@cfm.local> - %{version}-%{release}
- Build %{version}-%{release}. Release notes: CHANGELOG.md.

* Mon May 04 2026 CFM Maintainers <maintainers@cfm.local> - 0.0.0-1
- Fix cfm_clearance normalize_host trailing-dot pattern ("%.+$") to avoid invalid escape syntax.
- Add CI preflight check that requires cfm_clearance so Lua parse errors fail before deployment.
- Note: this regression could abort OpenResty/Angie require loading and surface as HTTP 500 responses.

* Tue Sep 02 2025 Chris <chris@nixpal.com> - 0.0.0-1
- Initial RPM packaging
