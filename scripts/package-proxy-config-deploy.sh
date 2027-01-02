#!/bin/sh
# Validate and deploy packaged CFM proxy configs for already-installed engines.
# This hook intentionally does not install an edge engine or bootstrap their
# repositories/certificates; it only refreshes packaged config files when the
# engine's own config test succeeds.

CFM_CONFIG_DIR=${CFM_CONFIG_DIR:-/usr/share/cfm/configs}
CFM_FALLBACK_CERT_DIR=${CFM_FALLBACK_CERT_DIR:-/var/lib/cfm/certs/selfsigned}

CFMEDGE_DETECTED=0
CFMEDGE_DEPLOYED=0
CFMEDGE_ACTIVE=0
CFMEDGE_NOT_ADOPTED=0

# cfmedge_adopted LIVE_CONF: true when cfm-edge's live config is CFM's, not
# the package's placeholder: it holds the adoption token line that
# configs/cfm-edge.conf carries (check_package_proxy_config_deploy.sh pins the
# two equal). A dedicated, never-changing line, not the header prose:
# changing it would silently un-adopt every node, whose live config keeps the
# old text. (The Go side's "CFM is wired in" signal for cfm-edge is its
# trusted_proxies.conf sidecar, edgeengine.Profiles ConfigHookPaths, which
# this deploy writes only on an adopted node.)
CFMEDGE_ADOPT_MARKER='# cfm-edge-adopted-by: cfm'
cfmedge_adopted() {
    grep -qxF "$CFMEDGE_ADOPT_MARKER" "$1" 2>/dev/null
}

find_first_executable() {
    ffe_cmd_name=$1
    shift

    ffe_found=$(command -v "$ffe_cmd_name" 2>/dev/null || true)
    if [ -n "$ffe_found" ] && [ -x "$ffe_found" ]; then
        printf '%s\n' "$ffe_found"
        return 0
    fi

    for ffe_candidate do
        if [ -x "$ffe_candidate" ]; then
            printf '%s\n' "$ffe_candidate"
            return 0
        fi
    done

    return 1
}

service_is_installed() {
    sii_unit=$1

    if ! command -v systemctl >/dev/null 2>&1; then
        return 1
    fi

    systemctl list-unit-files "$sii_unit" --no-legend 2>/dev/null | awk '{print $1}' | grep -x "$sii_unit" >/dev/null
}

service_is_active() {
    sia_unit=$1

    if ! command -v systemctl >/dev/null 2>&1; then
        return 1
    fi

    systemctl is-active --quiet "$sia_unit" 2>/dev/null
}

report_service_status() {
    rss_engine=$1
    rss_unit=$2

    if ! command -v systemctl >/dev/null 2>&1; then
        echo "CFM proxy config: $rss_engine service status unavailable (systemctl not found)"
        return 0
    fi

    if service_is_active "$rss_unit"; then
        echo "CFM proxy config: $rss_engine service is active: $rss_unit"
    elif service_is_installed "$rss_unit"; then
        echo "CFM proxy config: $rss_engine service is installed but not active: $rss_unit"
    else
        echo "CFM proxy config: $rss_engine service unit not installed: $rss_unit"
    fi
}

set_engine_state() {
    ses_engine=$1
    ses_detected=$2
    ses_active=$3
    ses_deployed=$4

    case "$ses_engine" in
        cfm-edge)
            CFMEDGE_DETECTED=$ses_detected
            CFMEDGE_ACTIVE=$ses_active
            CFMEDGE_DEPLOYED=$ses_deployed
            ;;
    esac
}

print_engine_summary_line() {
    pesl_engine=$1
    pesl_detected=$2
    pesl_active=$3
    pesl_deployed=$4

    if [ "$pesl_detected" -ne 1 ]; then
        echo "  $pesl_engine: not detected"
        return 0
    fi

    if [ "$pesl_active" -eq 1 ]; then
        pesl_active_text=active
    else
        pesl_active_text=inactive
    fi

    if [ "$pesl_deployed" -eq 1 ]; then
        pesl_deployed_text='config deployed'
    else
        pesl_deployed_text='config deploy failed'
    fi

    echo "  $pesl_engine: detected, $pesl_active_text, $pesl_deployed_text"
}

print_proxy_config_summary() {
    echo
    echo
    echo "CFM proxy config summary:"
    if [ "$CFMEDGE_NOT_ADOPTED" -eq 1 ]; then
        echo "  cfm-edge: installed, not adopted (left unchanged)"
    else
        print_engine_summary_line cfm-edge "$CFMEDGE_DETECTED" "$CFMEDGE_ACTIVE" "$CFMEDGE_DEPLOYED"
    fi

    # Every active edge, as "Label unit" pairs. More than one is ambiguous
    # (count with > 1, never == 2).
    ppcs_active=""
    ppcs_n=0
    [ "$CFMEDGE_ACTIVE" -eq 1 ] && { ppcs_active="$ppcs_active cfm-edge:cfm-edge"; ppcs_n=$((ppcs_n + 1)); }

    if [ "$ppcs_n" -gt 1 ]; then
        ppcs_labels=""
        for ppcs_e in $ppcs_active; do ppcs_labels="$ppcs_labels ${ppcs_e%%:*}"; done
        echo "  Active edge: ambiguous; more than one edge service is active:$ppcs_labels"
        echo "  Reload active edges with:"
        for ppcs_e in $ppcs_active; do echo "    systemctl reload ${ppcs_e#*:}"; done
	echo
	echo
    elif [ "$ppcs_n" -eq 1 ]; then
        ppcs_e=${ppcs_active# }
        echo "  Active edge: ${ppcs_e%%:*}"
        echo "  Reload active edge with: systemctl reload ${ppcs_e#*:}"
	echo
	echo
    else
	echo
        echo "  Active edge: none detected"
        echo "  No active edge reload needed. Configs are ready if you later switch engines."
	echo
    fi
}

# render_listener_config ENGINE DST [LIVE_DEST]: render the listener template
# to DST. LIVE_DEST (default DST) is the install path written into its header,
# so a staged copy renders byte-identical to the one that goes live.
render_listener_config() {
    rlc_engine=$1
    rlc_dst=$2
    rlc_live_dest=${3:-$2}
    rlc_template=$CFM_CONFIG_DIR/cfm-panel-listeners.conf.in

    if [ ! -f "$rlc_template" ]; then
        echo "WARNING: CFM proxy config: packaged listener template missing: $rlc_template"
        return 1
    fi

    rlc_dst_dir=$(dirname "$rlc_dst")
    rlc_tmp=$rlc_dst.tmp.$$
    if ! mkdir -p "$rlc_dst_dir"; then
        echo "WARNING: CFM proxy config: failed to create directory: $rlc_dst_dir"
        return 1
    fi

    if ! sed \
        -e "s|@ENGINE@|$rlc_engine|g" \
        -e "s|@LISTENER_DEST@|$rlc_live_dest|g" \
        "$rlc_template" > "$rlc_tmp"; then
        rm -f "$rlc_tmp"
        echo "WARNING: CFM proxy config: failed to render $rlc_dst"
        return 1
    fi

    if ! install -m 0644 -o root -g root "$rlc_tmp" "$rlc_dst"; then
        rm -f "$rlc_tmp"
        echo "WARNING: CFM proxy config: failed to install $rlc_dst"
        return 1
    fi

    rm -f "$rlc_tmp"
    return 0
}

# The sidecars the main config includes from the engine's live config dir.
CFM_SIDECARS="trusted_proxies.conf challenge_waf_bypass.conf cfm-panel-listeners.conf"

# The live dir is never changed until the engine has tested the NEW main config
# with the NEW sidecars. They used to be written into it first, so a failed
# test (or a failed main-config deploy) left untested sidecars live next to the
# OLD main config, and the edge's next restart could fail on them.
#
# stage_sidecars ENGINE STAGE LIVE_DIR: build every new sidecar in STAGE.
stage_sidecars() {
    ss_engine=$1
    ss_stage=$2
    ss_live=$3

    for ss_name in $CFM_SIDECARS; do
        if [ "$ss_name" = cfm-panel-listeners.conf ]; then
            # Rendered, not shipped; its header names the LIVE path so the
            # staged copy is byte-identical to the one that goes live.
            render_listener_config "$ss_engine" "$ss_stage/$ss_name" "$ss_live/$ss_name" || return 1
            continue
        fi
        if [ ! -f "$CFM_CONFIG_DIR/$ss_name" ]; then
            echo "WARNING: CFM proxy config: packaged file missing: $CFM_CONFIG_DIR/$ss_name"
            return 1
        fi
        cp "$CFM_CONFIG_DIR/$ss_name" "$ss_stage/$ss_name" || return 1
    done
    return 0
}

# stage_main_config SRC STAGE LIVE_DIR: copy the packaged main config to
# STAGE/main.conf with each `include LIVE_DIR/<sidecar>;` pointed at STAGE, so
# the engine test reads the new sidecars without them being live. Whether it
# really did is checked afterwards from the engine's own list of the files it
# read (tested_live_sidecars), not by parsing includes here: the engine
# resolves globs, relative paths, comments and multi-line includes itself.
stage_main_config() {
    smc_src=$1
    smc_stage=$2
    smc_live=$3

    smc_live_re=$(printf '%s\n' "$smc_live" | sed 's/[][\.*^$|]/\\&/g')
    smc_stage_rep=$(printf '%s\n' "$smc_stage" | sed 's/[\&|]/\\&/g')
    # One -e per sidecar, as separate arguments (a path with a space stays whole).
    set --
    for smc_name in $CFM_SIDECARS; do
        smc_name_re=$(printf '%s\n' "$smc_name" | sed 's/[.]/\\./g')
        set -- "$@" -e "s|$smc_live_re/$smc_name_re;|$smc_stage_rep/$smc_name;|g"
    done
    if ! sed "$@" "$smc_src" > "$smc_stage/main.conf"; then
        echo "WARNING: CFM proxy config: failed to stage $smc_src"
        return 1
    fi
    return 0
}

# tested_live_sidecars DUMP STAGE: from an engine's `-T` output, print every
# file it read whose name is a sidecar's but which is not the staged copy
# (a live or other copy the test read instead of the new one). Empty = the
# test read only staged sidecars.
tested_live_sidecars() {
    sed -n 's/^# configuration file \(.*\):$/\1/p' "$1" | while IFS= read -r tls_path; do
        for tls_name in $CFM_SIDECARS; do
            [ "${tls_path##*/}" = "$tls_name" ] || continue
            [ "$tls_path" = "$2/$tls_name" ] || printf '%s\n' "$tls_path"
        done
    done
}

# The tested files go live in one step, commit_files. Each is first written
# next to its live one as .NAME.cfm-new.PID (and each live sidecar copied to
# .NAME.cfm-old.PID, or marked .NAME.cfm-absent.PID); a failure there leaves
# the live dir untouched. Then they are renamed in (sidecars, then the main
# config: same directory, so each swap is atomic), and if a rename fails, or
# the run is killed during them, the sidecars already renamed are put back.
# The temp names start with a dot and don't end in .conf, so an
# `include *.conf` glob never sees them.
CFM_COMMIT_LIVE=""   # live sidecar dir of the commit in progress
CFM_COMMIT_MAIN_TMP="" # its temp (.NAME.cfm-new.PID) next to it
CFM_COMMIT_BACKUP="" # the .cfm-prepkg backup this commit made (removed on rollback)
CFM_COMMITTING=0     # 1 while renames are under way (the trap rolls back)
CFM_RESTORE_FAILED=0 # 1 if a rollback could not put a sidecar back
CFM_KEEP_OLD=""      # sidecars whose .cfm-old copy cleanup must NOT remove

commit_files() {
    cf_stage=$1
    cf_live=$2
    cf_src=$3
    cf_dst=$4

    CFM_COMMIT_LIVE=$cf_live
    cf_dst_dir=$(dirname "$cf_dst")
    CFM_COMMIT_MAIN_TMP=$cf_dst_dir/.$(basename "$cf_dst").cfm-new.$$
    CFM_RESTORE_FAILED=0
    CFM_KEEP_OLD=""
    if ! mkdir -p "$cf_live" "$cf_dst_dir"; then
        echo "WARNING: CFM proxy config: failed to create $cf_live / $cf_dst_dir"
        return 1
    fi

    # A .cfm-old left by an earlier run killed hard under the SAME PID may be
    # the only good copy of that sidecar: check them all before creating
    # anything, keep every one, and don't deploy.
    cf_stale=""
    for cf_name in $CFM_SIDECARS; do
        if [ -e "$cf_live/.$cf_name.cfm-old.$$" ] || [ -L "$cf_live/.$cf_name.cfm-old.$$" ]; then
            cf_stale="$cf_stale $cf_name"
        fi
    done
    if [ -n "$cf_stale" ]; then
        for cf_name in $cf_stale; do
            echo "WARNING: CFM proxy config: $cf_live/.$cf_name.cfm-old.$$ already exists (from an interrupted earlier run?); check it, then remove it"
        done
        CFM_KEEP_OLD=$cf_stale   # cleanup must not remove any of them
        commit_cleanup
        return 1
    fi

    for cf_name in $CFM_SIDECARS; do
        if ! install -m 0644 -o root -g root "$cf_stage/$cf_name" "$cf_live/.$cf_name.cfm-new.$$"; then
            echo "WARNING: CFM proxy config: failed to write $cf_live/.$cf_name.cfm-new.$$"
            commit_cleanup
            return 1
        fi
        if [ -e "$cf_live/$cf_name" ] || [ -L "$cf_live/$cf_name" ]; then
            # A hard link, not a copy: a rollback then puts back the very
            # file (inode, links, xattrs/SELinux label), not a lookalike.
            ln -P "$cf_live/$cf_name" "$cf_live/.$cf_name.cfm-old.$$" 2>/dev/null \
                || cp -pP "$cf_live/$cf_name" "$cf_live/.$cf_name.cfm-old.$$" \
                || { commit_cleanup; return 1; }
        else
            : > "$cf_live/.$cf_name.cfm-absent.$$" || { commit_cleanup; return 1; }
        fi
    done
    if ! install -m 0644 -o root -g root "$cf_src" "$CFM_COMMIT_MAIN_TMP"; then
        echo "WARNING: CFM proxy config: failed to write the new config next to $cf_dst"
        commit_cleanup
        return 1
    fi
    cf_backup=""
    if [ -f "$cf_dst" ]; then
        cf_backup=$cf_dst.cfm-prepkg.$(date +%Y%m%d%H%M%S)
        # Recorded BEFORE the copy: a signal right after cp returns must still
        # find (and remove) it.
        CFM_COMMIT_BACKUP=$cf_backup
        if ! cp -a "$cf_dst" "$cf_backup"; then
            echo "WARNING: CFM proxy config: failed to back up $cf_dst"
            commit_cleanup
            return 1
        fi
    fi

    CFM_COMMITTING=1
    for cf_name in $CFM_SIDECARS; do
        if ! mv -f "$cf_live/.$cf_name.cfm-new.$$" "$cf_live/$cf_name"; then
            echo "WARNING: CFM proxy config: failed to install $cf_live/$cf_name; restoring the previous sidecars"
            commit_rollback
            return 1
        fi
    done
    if ! mv -f "$CFM_COMMIT_MAIN_TMP" "$cf_dst"; then
        echo "WARNING: CFM proxy config: failed to deploy $cf_dst; restoring the previous sidecars"
        commit_rollback
        return 1
    fi
    CFM_COMMIT_BACKUP=""   # a real deploy keeps its backup, as before
    CFM_COMMITTING=0
    commit_cleanup
    [ -n "$cf_backup" ] && echo "CFM proxy config: backed up $cf_dst to $cf_backup"
    echo "CFM proxy config: deployed $cf_dst"
    prune_prepkg_backups "$cf_dst" "${CFM_PREPKG_KEEP:-10}" "$cf_backup"
    return 0
}

# is_prepkg_backup DST FILE: FILE is one of the backups commit_files makes,
# DST.cfm-prepkg.<YYYYmmddHHMMSS>, as a regular file (not a symlink).
is_prepkg_backup() {
    ipb_ts=${2#"$1".cfm-prepkg.}
    case "$ipb_ts" in
        [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;;
        *) return 1 ;;
    esac
    [ -f "$2" ] && [ ! -L "$2" ]
}

# prune_prepkg_backups DST KEEP [CURRENT]: after a successful deploy, keep only
# the KEEP newest DST.cfm-prepkg.<timestamp> backups. Every upgrade adds one and
# nothing removed them (a node upgraded since May had ~90). The timestamp sorts
# in time order, and so does the glob. Only that exact name form is touched,
# never a hand-made copy; KEEP=0 (CFM_PREPKG_KEEP=0), or any value of 10 or more
# digits, keeps them all. CURRENT, the
# backup this run just made, is never removed, even when older backups carry
# later timestamps (a clock that was ahead, a timezone change).
prune_prepkg_backups() {
    ppb_dst=$1
    ppb_cur=${3:-}
    case "$2" in ''|*[!0-9]*) return 0 ;; esac
    ppb_keep=${2#"${2%%[!0]*}"}   # drop leading zeros: shell arithmetic reads 08 as octal
    [ -n "$ppb_keep" ] || return 0
    # 10+ digits means "keep them all": no arithmetic on it (bash wraps a
    # 20-digit value to a negative number, dash aborts on it).
    case "$ppb_keep" in ??????????*) return 0 ;; esac
    # One listing for both the count and the removal.
    set --
    for ppb_f in "$ppb_dst".cfm-prepkg.*; do
        is_prepkg_backup "$ppb_dst" "$ppb_f" && set -- "$@" "$ppb_f"
    done
    ppb_drop=$(($# - ppb_keep))
    [ "$ppb_drop" -gt 0 ] || return 0
    # Bound the ATTEMPTS, not the successes: an old backup that can't be
    # removed (immutable, EPERM) must not make a newer one go in its place.
    ppb_tried=0
    ppb_removed=0
    for ppb_f in "$@"; do
        [ "$ppb_tried" -lt "$ppb_drop" ] || break
        [ "$ppb_f" = "$ppb_cur" ] && continue
        ppb_tried=$((ppb_tried + 1))
        rm -f "$ppb_f" 2>/dev/null && ppb_removed=$((ppb_removed + 1))
    done
    echo "CFM proxy config: removed $ppb_removed old backup(s) of $ppb_dst, keeping the newest $ppb_keep (CFM_PREPKG_KEEP)"
    if [ "$ppb_removed" -lt "$ppb_tried" ]; then
        echo "WARNING: CFM proxy config: could not remove $((ppb_tried - ppb_removed)) old backup(s) of $ppb_dst"
    fi
}

# commit_rollback: put back each sidecar this commit actually renamed in (its
# .cfm-new temp is gone), or remove one that did not exist before; then clean
# up. If the main config was already renamed in too (a signal between that
# rename and the end of commit_files), the commit is complete: keep it.
commit_rollback() {
    if [ -n "$CFM_COMMIT_MAIN_TMP" ] && [ ! -e "$CFM_COMMIT_MAIN_TMP" ]; then
        CFM_COMMITTING=0
        CFM_COMMIT_BACKUP=""
        commit_cleanup
        return 0
    fi
    for cr_name in $CFM_SIDECARS; do
        cr_live=$CFM_COMMIT_LIVE/$cr_name
        [ -e "$CFM_COMMIT_LIVE/.$cr_name.cfm-new.$$" ] && continue   # never renamed in
        if [ -e "$CFM_COMMIT_LIVE/.$cr_name.cfm-old.$$" ] || [ -L "$CFM_COMMIT_LIVE/.$cr_name.cfm-old.$$" ]; then
            if ! mv -f "$CFM_COMMIT_LIVE/.$cr_name.cfm-old.$$" "$cr_live"; then
                # Keep the only good copy under a name cleanup never removes;
                # if even that rename fails, leave it where it is and exempt it.
                cr_kept=$cr_live.cfm-restore-failed.$$
                if ! mv -f "$CFM_COMMIT_LIVE/.$cr_name.cfm-old.$$" "$cr_kept" 2>/dev/null; then
                    cr_kept=$CFM_COMMIT_LIVE/.$cr_name.cfm-old.$$
                    CFM_KEEP_OLD="$CFM_KEEP_OLD $cr_name"
                fi
                CFM_RESTORE_FAILED=1
                echo "WARNING: CFM proxy config: could not restore $cr_live; the previous copy is $cr_kept - put it back before reloading the edge"
            fi
        elif [ -e "$CFM_COMMIT_LIVE/.$cr_name.cfm-absent.$$" ]; then
            rm -f "$cr_live"
        fi
    done
    CFM_COMMITTING=0
    commit_cleanup
}

# commit_cleanup: remove this run's temp, marker and backup files. (A backup
# that could not be restored was already moved to a kept name.) The main
# config's .cfm-prepkg backup is removed too unless the commit completed
# (commit_files clears CFM_COMMIT_BACKUP then): a run that deployed nothing -
# a failure, or a signal before the renames - leaves no new file behind.
commit_cleanup() {
    [ -n "$CFM_COMMIT_BACKUP" ] && rm -f "$CFM_COMMIT_BACKUP"
    CFM_COMMIT_BACKUP=""
    [ -n "$CFM_COMMIT_LIVE" ] || return 0
    for cc_name in $CFM_SIDECARS; do
        rm -f "$CFM_COMMIT_LIVE/.$cc_name.cfm-new.$$" "$CFM_COMMIT_LIVE/.$cc_name.cfm-absent.$$"
        case " $CFM_KEEP_OLD " in
            *" $cc_name "*) ;;   # the only good copy of a sidecar: keep it
            *) rm -f "$CFM_COMMIT_LIVE/.$cc_name.cfm-old.$$" ;;
        esac
    done
    [ -n "$CFM_COMMIT_MAIN_TMP" ] && rm -f "$CFM_COMMIT_MAIN_TMP"
    CFM_COMMIT_LIVE=""
    CFM_COMMIT_MAIN_TMP=""
}

# Roll back a commit cut short, and remove the staging dir. Called directly
# between steps, and from the exit trap (cleanup_on_exit).
cleanup_proxy_deploy() {
    if [ "$CFM_COMMITTING" -eq 1 ]; then
        commit_rollback
    else
        commit_cleanup
    fi
    [ -n "$CFM_STAGE_DIR" ] && rm -rf "$CFM_STAGE_DIR"
    CFM_STAGE_DIR=""
    return 0
}

# acquire_deploy_lock LOCKFILE SECONDS: serialise runs of this helper (the
# postinst and, say, a manual run): the stale-leftover sweep and the commit
# of one run must never overlap another's. Without flock, carry on as before.
# Returns 1 if another run held it for SECONDS, 2 if it could not be opened
# (the caller warns and carries on unserialised). The lock lives in a
# root-only dir (/run), never in world-writable /run/lock, where any user
# could hold it to block every upgrade's deploy, or plant a symlink.
acquire_deploy_lock() {
    command -v flock >/dev/null 2>&1 || return 0
    mkdir -p "$(dirname "$1")" 2>/dev/null
    # exec is a special builtin: a failed redirection on it exits dash
    # outright (no "|| return"), so first check the file can be opened.
    ( : >>"$1" ) 2>/dev/null || return 2
    exec 9>>"$1" || return 2
    flock -w "$2" 9 || return 1
}

# Exit trap: a second signal (another Ctrl-C) must not cut the rollback short.
cleanup_on_exit() {
    trap '' HUP INT TERM PIPE
    cleanup_proxy_deploy
    drop_test_created_cfmedge_logs
}

# `nginx -t` creates every access_log/error_log file its config names. On a
# node prepared with install-edge.sh whose live edge is not cfm-edge yet, the
# cfm-edge config tests below (process_engine's -T, the IPv6
# listen script's -t) would leave fresh EMPTY files in /var/log/cfm-edge on
# every upgrade, and edgelog (newest mtime wins) would then read those
# instead of the live edge's logs (edge_error_tail, whats_wrong). Remember
# what was there before the first test, and afterwards remove only the EMPTY
# regular files that were not (the same rule as install-edge.sh's
# snapshot_edge_logs / drop_test_created_logs), never while cfm-edge may be
# running (cfm_edge_may_run): its own empty log is then the live one. A file that was already
# there, or one with content, is never touched.
CFMEDGE_LOG_DIR=${CFM_CFMEDGE_LOG_DIR:-/var/log/cfm-edge}
CFMEDGE_LOG_SNAPSHOT_TAKEN=0
CFMEDGE_LOG_SNAPSHOT=""
snapshot_cfmedge_logs() {
    # The trailing / makes find list a symlinked log dir's files.
    CFMEDGE_LOG_SNAPSHOT=$(find "$CFMEDGE_LOG_DIR/" -maxdepth 1 -type f 2>/dev/null | sort)
    CFMEDGE_LOG_SNAPSHOT_TAKEN=1
}

# cfm_edge_may_run: true unless cfm-edge.service is plainly down and no
# cfm-edge process exists. `is-active --quiet` alone reads a unit that is
# still `activating` (or `reloading`) as down, and a cfm-edge started after
# the snapshot holds its new, still-empty logs open: removing them would
# send its log lines to deleted files.
cfm_edge_may_run() {
    if command -v systemctl >/dev/null 2>&1; then
        case $(systemctl is-active cfm-edge.service 2>/dev/null) in
            inactive|failed|unknown|"") ;;
            *) return 0 ;;
        esac
    fi
    command -v pgrep >/dev/null 2>&1 && pgrep -x cfm-edge >/dev/null 2>&1 && return 0
    return 1
}

# Idempotent (the EXIT trap runs it again); a no-op without a snapshot.
drop_test_created_cfmedge_logs() {
    [ "$CFMEDGE_LOG_SNAPSHOT_TAKEN" -eq 1 ] || return 0
    CFMEDGE_LOG_SNAPSHOT_TAKEN=0
    cfm_edge_may_run && return 0
    find "$CFMEDGE_LOG_DIR/" -maxdepth 1 -type f 2>/dev/null | while IFS= read -r dtc_f; do
        [ -n "$dtc_f" ] || continue
        printf '%s\n' "$CFMEDGE_LOG_SNAPSHOT" | grep -qxF -- "$dtc_f" && continue
        if [ ! -s "$dtc_f" ] && rm -f -- "$dtc_f"; then
            echo "CFM proxy config: removed $dtc_f (empty, created by the cfm-edge config test; cfm-edge.service not active, no cfm-edge process)"
        fi
    done
    return 0
}

ensure_fallback_cert_if_missing() {
    efc_cert_dir=$CFM_FALLBACK_CERT_DIR
    efc_cert_file=$efc_cert_dir/fullchain.pem
    efc_key_file=$efc_cert_dir/privkey.pem

    if [ -s "$efc_cert_file" ] && [ -s "$efc_key_file" ]; then
        chown root:cfm "$efc_cert_file" "$efc_key_file" 2>/dev/null || true
        chmod 0640 "$efc_cert_file" "$efc_key_file" 2>/dev/null || true
        echo "CFM proxy config: fallback certs already present: $efc_cert_file $efc_key_file"
        return 0
    fi

    if ! mkdir -p "$efc_cert_dir"; then
        return 1
    fi

    if ! openssl req \
        -x509 \
        -nodes \
        -days 3650 \
        -newkey rsa:2048 \
        -keyout "$efc_key_file" \
        -out "$efc_cert_file" \
        -subj "/C=US/ST=State/L=City/O=CFM/CN=localhost"; then
        return 1
    fi

    if ! chown root:cfm "$efc_cert_file" "$efc_key_file" 2>/dev/null; then
        return 1
    fi

    if ! chmod 0640 "$efc_cert_file" "$efc_key_file"; then
        return 1
    fi

    echo "CFM proxy config: created self-signed fallback cert: $efc_cert_file"
    return 0
}

# wants_own_store CONF: the config has cfm-edge's own certificate store with
# no Lua behind it (`cfm_certs_shadow ... own=on`, outside a comment).
wants_own_store() {
    sed 's/#.*//' "$1" | grep -E '^[[:space:]]*cfm_certs_shadow[[:space:]].*[[:space:]]own=on' >/dev/null
}

process_engine() {
    pe_engine=$1
    pe_bin=$2
    pe_main_src=$3
    pe_main_dst=$4
    pe_sidecar_dir=$5
    pe_unit=$6

    pe_active=0
    if service_is_active "$pe_unit"; then
        pe_active=1
    fi
    set_engine_state "$pe_engine" 1 "$pe_active" 0

    echo "CFM proxy config: $pe_engine detected at $pe_bin"
    report_service_status "$pe_engine" "$pe_unit"

    pe_unchanged="leaving existing sidecars and $(basename "$pe_main_dst") unchanged"
    if [ ! -f "$pe_main_src" ]; then
        echo "WARNING: CFM proxy config: packaged $pe_engine config missing: $pe_main_src; $pe_unchanged"
        return 0
    fi
    # A cfm-edge without own= refuses the new config (docs/ssl-collector.md
    # "Phase 4c"). The test below would say so too, as an "invalid parameter";
    # say what it means and what to do instead. The exported symbol's name is
    # in the binary's string table; grep failing to read it (2) is unknown:
    # the test decides.
    if wants_own_store "$pe_main_src"; then
        pe_rc=0
        grep -qaF cfm_certs_own_v1 "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin is too old for this CFM's edge config:"
            echo "WARNING: it cannot serve the certificates without the edge's Lua (no own=, cfm-edge before 2026-12-24)."
            echo "WARNING: the edge config was NOT deployed; $pe_unchanged."
            echo "WARNING: the edge goes on with its present config. Upgrade cfm-edge, then run:"
            echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh && systemctl reload $pe_unit"
            echo "################################################################"
            return 0
        fi
        # The packages refuse such a pair; a forced install does not. The edge's
        # Lua is in place already, so the config goes on: this only says it.
        pe_rc=0
        grep -qaF cfm_clear_check_v1 "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin cannot check CFM's clearance cookie (cfm-edge before 1.31.11-20261227.231205),"
            echo "WARNING: and this CFM's Lua no longer does: whoever solves the challenge meets it again. Upgrade cfm-edge."
            echo "################################################################"
        fi
    fi
    # The same for the guard of the challenge's cookies (cfm-edge
    # NATIVE-CLEARANCE.md, C5): an unknown directive fails the test.
    if sed 's/#.*//' "$pe_main_src" | grep -Eq '^[[:space:]]*cfm_clear_guard[[:space:]]+on'; then
        pe_rc=0
        grep -qaF cfm_clear_guard "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin is too old for this CFM's edge config (no cfm_clear_guard)."
            echo "WARNING: the edge config was NOT deployed; $pe_unchanged."
            echo "WARNING: the edge goes on with its present config. Upgrade cfm-edge, then run:"
            echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh && systemctl reload $pe_unit"
            echo "################################################################"
            return 0
        fi
    fi
    # The same for the throttles' counters (cfm-edge NATIVE-TABLES.md, "The throttles").
    if sed 's/#.*//' "$pe_main_src" | grep -Eq '^[[:space:]]*cfm_throttle[[:space:]]+on'; then
        pe_rc=0
        grep -qaF cfm_throttle "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin is too old for this CFM's edge config (no cfm_throttle)."
            echo "WARNING: the edge config was NOT deployed; $pe_unchanged."
            echo "WARNING: the edge goes on with its present config. Upgrade cfm-edge, then run:"
            echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh && systemctl reload $pe_unit"
            echo "################################################################"
            return 0
        fi
    fi
    # The same for the line of each request (cfm-edge NATIVE-LOG.md): the text is one of its messages.
    if sed 's/#.*//' "$pe_main_src" | grep -Eq '^[[:space:]]*cfm_log[[:space:]]'; then
        pe_rc=0
        grep -qaF "a line of each request to" "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin is too old for this CFM's edge config (no cfm_log)."
            echo "WARNING: the edge config was NOT deployed; $pe_unchanged."
            echo "WARNING: the edge goes on with its present config, and once it reloads the daemon hears of no request. Upgrade cfm-edge, then run:"
            echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh && systemctl reload $pe_unit"
            echo "################################################################"
            return 0
        fi
    fi
    # The same for what the edge does now (cfm-edge NATIVE-STATUS.md).
    if sed 's/#.*//' "$pe_main_src" | grep -Eq '^[[:space:]]*cfm_stats[[:space:]]*;'; then
        pe_rc=0
        grep -qaF cfm_stats "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin is too old for this CFM's edge config (no cfm_stats)."
            echo "WARNING: the edge config was NOT deployed; $pe_unchanged."
            echo "WARNING: the edge goes on with its present config. Upgrade cfm-edge, then run:"
            echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh && systemctl reload $pe_unit"
            echo "################################################################"
            return 0
        fi
    fi
    # The same for what the daemon is told with a solved challenge (cfm-edge NATIVE-FLOW.md, step 6).
    if sed 's/#.*//' "$pe_main_src" | grep -qF '$cfm_tls_stamp;'; then
        pe_rc=0
        grep -qaF cfm_tls_stamp "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin is too old for this CFM's edge config (no cfm_tls_stamp)."
            echo "WARNING: the edge config was NOT deployed; $pe_unchanged."
            echo "WARNING: the edge goes on with its present config. Upgrade cfm-edge, then run:"
            echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh && systemctl reload $pe_unit"
            echo "################################################################"
            return 0
        fi
    fi
    # The same for cPanel's ports, whose listeners name cfm_flow panel (cfm-edge NATIVE-PANEL.md, P2).
    if sed 's/#.*//' "$CFM_CONFIG_DIR/cfm-panel-listeners.conf.in" 2>/dev/null | grep -Eq '^[[:space:]]*cfm_flow[[:space:]]+panel[[:space:]]'; then
        pe_rc=0
        grep -qaF cfm_panel_solved_v1 "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin is too old for this CFM's panel listeners (no cfm_flow panel, or no cfm_flow solved)."
            echo "WARNING: the edge config was NOT deployed; $pe_unchanged."
            echo "WARNING: the edge goes on with its present config. Upgrade cfm-edge, then run:"
            echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh && systemctl reload $pe_unit"
            echo "################################################################"
            return 0
        fi
    fi
    # The same for the edge tables' second file (cfm-edge NATIVE-TABLES.md, T4): a
    # cfm-edge without spare= refuses the directive. "invalid spare=" is one of
    # its messages.
    if sed 's/#.*//' "$pe_main_src" | grep -Eq '^[[:space:]]*cfm_tables[[:space:]].*spare='; then
        pe_rc=0
        grep -qaF 'invalid spare=' "$pe_bin" || pe_rc=$?
        if [ "$pe_rc" -eq 1 ]; then
            echo "################################################################"
            echo "WARNING: CFM proxy config: $pe_bin is too old for this CFM's edge config (cfm_tables without spare=)."
            echo "WARNING: The edge bans, client denies, lockdowns, fingerprint policies and user-agent rules act only if"
            echo "WARNING: the present config already has cfm_tables (/etc/cfm-edge/cfm-tables.conf)."
            echo "WARNING: the edge config was NOT deployed; $pe_unchanged."
            echo "WARNING: the edge goes on with its present config. Upgrade cfm-edge, then run:"
            echo "WARNING:     /usr/share/cfm/scripts/package-proxy-config-deploy.sh && systemctl reload $pe_unit"
            echo "################################################################"
            return 0
        fi
    fi
    # A run killed hard (SIGKILL: no trap) can leave a stage dir, .cfm-new
    # temps or .cfm-absent markers here; none holds anything but packaged
    # data or nothing. (.cfm-old /
    # .cfm-restore-failed copies are never touched: one may be the only good
    # copy of a sidecar.)
    rm -rf "$pe_sidecar_dir"/.cfm-proxy-stage.* 2>/dev/null
    rm -f "$pe_sidecar_dir"/.*.cfm-new.* "$pe_sidecar_dir"/.*.cfm-absent.* \
        "$(dirname "$pe_main_dst")"/.*.cfm-new.* 2>/dev/null

    # Stage inside the live dir itself (a dot-dir, so an `include *.conf` glob
    # never reaches it): no dependency on /tmp or TMPDIR, which may be full or
    # missing on the host, and nothing is written outside the engine's own dir.
    if ! mkdir -p "$pe_sidecar_dir" \
        || ! CFM_STAGE_DIR=$(mktemp -d "$pe_sidecar_dir/.cfm-proxy-stage.XXXXXX"); then
        CFM_STAGE_DIR=""
        echo "WARNING: CFM proxy config: $pe_engine: cannot create a staging dir; $pe_unchanged"
        return 0
    fi
    pe_stage=$CFM_STAGE_DIR

    if ! stage_sidecars "$pe_engine" "$pe_stage" "$pe_sidecar_dir" \
        || ! stage_main_config "$pe_main_src" "$pe_stage" "$pe_sidecar_dir"; then
        echo "WARNING: CFM proxy config: $pe_engine sidecar staging failed; $pe_unchanged"
        cleanup_proxy_deploy
        return 0
    fi

    # -T (nginx >= 1.9.2) is what proves which files were read.
    if ! "$pe_bin" -h 2>&1 | grep -- '-T' >/dev/null; then
        echo "WARNING: CFM proxy config: $pe_bin has no -T option (engine too old); cannot test the new sidecars safely; $pe_unchanged"
        cleanup_proxy_deploy
        return 0
    fi

    # Test the packaged main config, staged so its sidecar includes read the
    # NEW sidecars. -T is -t plus a dump that names every file the engine
    # read ("# configuration file PATH:"); the dump goes to a file, the
    # engine's verdict to the terminal as before. Sidecars are never tested
    # with -c on their own: they are not valid standalone configs.
    echo "CFM proxy config: testing $pe_engine config with: $pe_bin -T -c $pe_stage/main.conf (packaged $pe_main_src + new sidecars)"
    if ! "$pe_bin" -T -c "$pe_stage/main.conf" > "$pe_stage/.dump"; then
        echo "WARNING: CFM proxy config: $pe_engine config test failed; command failed: $pe_bin -T -c $pe_stage/main.conf"
        echo "WARNING: CFM proxy config: (that staged dir is removed now; its main.conf is $pe_main_src with the sidecar includes moved - same line numbers - and its sidecars are the packaged ones in $CFM_CONFIG_DIR, cfm-panel-listeners.conf rendered from cfm-panel-listeners.conf.in)"
        echo "WARNING: CFM proxy config: $pe_engine config test failed; $pe_unchanged"
        cleanup_proxy_deploy
        return 0
    fi
    pe_live_read=$(tested_live_sidecars "$pe_stage/.dump" "$pe_stage")
    if [ -n "$pe_live_read" ]; then
        echo "WARNING: CFM proxy config: $pe_engine config test read a sidecar other than the new one ($(printf '%s' "$pe_live_read" | tr '\n' ' ')); $pe_main_src includes it in a form this helper does not redirect; $pe_unchanged"
        cleanup_proxy_deploy
        return 0
    fi
    # Every staged sidecar the staged main config names must be in the list:
    # a missing one means the list is incomplete (e.g. the dump write hit a
    # full disk - the engine ignores that and still exits 0), and a guard
    # that cannot see must fail. A commented-out include is not read, so
    # comments don't count.
    for pe_name in $CFM_SIDECARS; do
        sed 's/#.*//' "$pe_stage/main.conf" | grep -F "$pe_stage/$pe_name" >/dev/null || continue
        if ! grep -qxF "# configuration file $pe_stage/$pe_name:" "$pe_stage/.dump"; then
            echo "WARNING: CFM proxy config: $pe_engine -T did not list $pe_stage/$pe_name; cannot confirm the test read the new sidecars; $pe_unchanged"
            cleanup_proxy_deploy
            return 0
        fi
    done
    echo "CFM proxy config: $pe_engine config test passed"

    if commit_files "$pe_stage" "$pe_sidecar_dir" "$pe_main_src" "$pe_main_dst"; then
        set_engine_state "$pe_engine" 1 "$pe_active" 1
    elif [ "$CFM_RESTORE_FAILED" -eq 1 ]; then
        echo "WARNING: CFM proxy config: $pe_engine: deploy failed and a sidecar could not be restored (see above); fix it before reloading $pe_engine"
    else
        echo "WARNING: CFM proxy config: $pe_engine: $pe_unchanged"
    fi
    cleanup_proxy_deploy

    return 0
}

# Install /etc/logrotate.d/logrotate-cfm and the hourly runner that lets its
# `maxsize` caps fire between the distro's once-a-day logrotate pass.
#
# This runs from the package postinst rather than only from an installer on
# purpose: the installers are run once by hand, so a host that had only ever
# been package-upgraded had no rotation at all for the old OpenResty edge
# logs (access.log reaching hundreds of GB) and none for /var/log/cfm/.
#
# Any failure is a warning, never fatal — an unrotated log must not abort an
# upgrade.
deploy_logrotate_config() {
    dlc_src="$CFM_CONFIG_DIR/logrotate-cfm"
    dlc_dst=${CFM_LOGROTATE_DST:-/etc/logrotate.d/logrotate-cfm}

    if [ "$(id -u 2>/dev/null || echo 1)" -ne 0 ]; then
        echo "CFM logrotate: not running as root; skipping"
        return 0
    fi

    if [ ! -f "$dlc_src" ]; then
        echo "WARNING: CFM logrotate: packaged config missing: $dlc_src"
        return 0
    fi

    # A stray .bak beside the config is read as a SECOND config by any
    # logrotate whose taboo-extension list predates ".bak" — every path then
    # appears twice, logrotate reports "duplicate log entry" and the run
    # aborts. Older installers left exactly that file behind.
    if [ -e "$dlc_dst.bak" ]; then
        rm -f "$dlc_dst.bak" &&
            echo "CFM logrotate: removed stale $dlc_dst.bak (read as a duplicate config)"
    fi

    mkdir -p "$(dirname "$dlc_dst")" 2>/dev/null || true

    # Refresh policy: a fleet-wide rotation fix is worthless if it does not
    # land on upgrade, but an operator who retuned `rotate` must not lose it
    # silently — so stamp what we shipped and only overwrite a file still
    # matching that stamp. (This used to say "same policy as the Lua runtime
    # sync in the postinst"; that loop was removed 2026-09-22 because Lua is
    # package-owned and the loop's own protection could never fire. THIS stamp
    # logic is live and unrelated: different directory — /var/lib/cfm/.packaged,
    # not /var/lib/cfm/lua/.packaged — and it guards a file the package does
    # NOT own, which is exactly why it is still needed here.)
    #
    #   missing                      -> install
    #   identical to packaged        -> nothing to do
    #   unchanged since we last      -> force refresh (the normal upgrade path)
    #     deployed (stamp matches)
    #   locally modified             -> back up, then force refresh, and say so
    #
    # The stamp is what separates the last two: without it every version bump
    # would look like a local edit and spam backups.
    dlc_stamp_dir=/var/lib/cfm/.packaged
    dlc_stamp="$dlc_stamp_dir/logrotate-cfm.sha256"
    dlc_new_hash=$(sha256sum "$dlc_src" 2>/dev/null | awk '{print $1}')

    if [ -e "$dlc_dst" ]; then
        dlc_cur_hash=$(sha256sum "$dlc_dst" 2>/dev/null | awk '{print $1}')
        dlc_old_hash=""
        [ -f "$dlc_stamp" ] && dlc_old_hash=$(cat "$dlc_stamp" 2>/dev/null || true)

        if [ -n "$dlc_cur_hash" ] && [ "$dlc_cur_hash" = "$dlc_new_hash" ]; then
            echo "CFM logrotate: already current $dlc_dst"
            mkdir -p "$dlc_stamp_dir" 2>/dev/null || true
            printf '%s\n' "$dlc_new_hash" > "$dlc_stamp" 2>/dev/null || true
            deploy_logrotate_cron
            validate_logrotate_config "$dlc_dst"
            return 0
        fi

        if [ -z "$dlc_old_hash" ] || [ "$dlc_cur_hash" != "$dlc_old_hash" ]; then
            dlc_backup="/var/lib/cfm/backups/logrotate-cfm.local-prepkg.$(date +%s)"
            mkdir -p /var/lib/cfm/backups 2>/dev/null || true
            if cp -a "$dlc_dst" "$dlc_backup" 2>/dev/null; then
                echo "WARNING: CFM logrotate: $dlc_dst was modified locally; backup saved to $dlc_backup"
            else
                echo "WARNING: CFM logrotate: $dlc_dst was modified locally and could not be backed up; overwriting"
            fi
        fi
    fi

    if cp -f "$dlc_src" "$dlc_dst" 2>/dev/null; then
        chmod 0644 "$dlc_dst" 2>/dev/null || true
        mkdir -p "$dlc_stamp_dir" 2>/dev/null || true
        printf '%s\n' "$dlc_new_hash" > "$dlc_stamp" 2>/dev/null || true
        echo "CFM logrotate: deployed $dlc_dst"
    else
        echo "WARNING: CFM logrotate: failed to deploy $dlc_dst"
        remove_logrotate_dropin # independent of the config file
        return 0
    fi

    deploy_logrotate_cron
    validate_logrotate_config "$dlc_dst"

    return 0
}

# The hourly runner is a script, not an operator knob, so it is refreshed
# unconditionally. No dot in the basename: run-parts skips /etc/cron.hourly
# entries that contain one.
deploy_logrotate_cron() {
    dlcr_src="$CFM_CONFIG_DIR/cfm-logrotate.cron"
    dlcr_dst=${CFM_LOGROTATE_CRON_DST:-/etc/cron.hourly/cfm-logrotate}

    if [ ! -f "$dlcr_src" ]; then
        echo "WARNING: CFM logrotate: hourly runner missing: $dlcr_src"
        return 0
    fi

    mkdir -p "$(dirname "$dlcr_dst")" 2>/dev/null || true
    if cp -f "$dlcr_src" "$dlcr_dst" 2>/dev/null; then
        chmod 0755 "$dlcr_dst" 2>/dev/null || true
        echo "CFM logrotate: deployed hourly pass $dlcr_dst"
    else
        echo "WARNING: CFM logrotate: failed to deploy $dlcr_dst"
    fi

    remove_logrotate_dropin
    return 0
}

# OpenResty support was removed (2026-12-13). Older packages installed a
# systemd drop-in that let logrotate.service write the OpenResty logs under
# /usr/local (EL9 runs it with ProtectSystem=full); remove it, and reload
# systemd only when it was there. Never fatal.
remove_logrotate_dropin() {
    rld_dst=${CFM_LOGROTATE_DROPIN_DST:-/etc/systemd/system/logrotate.service.d/cfm-openresty.conf}
    rld_systemctl=${CFM_SYSTEMCTL:-systemctl}

    [ -f "$rld_dst" ] || return 0
    if rm -f "$rld_dst" 2>/dev/null; then
        rmdir "$(dirname "$rld_dst")" 2>/dev/null || true
        echo "CFM logrotate: removed $rld_dst (OpenResty is no longer supported)"
        "$rld_systemctl" daemon-reload >/dev/null 2>&1 ||
            echo "WARNING: CFM logrotate: systemctl daemon-reload failed; the removal applies after the next reload"
    else
        echo "WARNING: CFM logrotate: failed to remove $rld_dst"
    fi
    return 0
}

# The IPv6 listen decision (docs/edge-ipv6.md): install the oneshot unit that
# runs scripts/cfm-edge-listen-v6.sh before every edge start and the drop-in
# that pulls it into cfm-edge.service (refreshed when they differ, systemd
# reloaded only then; skipped on a host without systemd), then run the script
# once (`deploy`): it keeps or removes the two listen sidecars and re-tests
# kept ones with the edge's own config test, but never writes new ones
# (turning IPv6 on is `render`, by hand: it reloads the edge and confirms the
# listen). It runs after the configs were deployed, so that test reads the
# new main config. Nothing here reloads the edge: a change applies at its
# next start or reload. Any failure is a warning, never fatal.
deploy_edge_listen_v6() {
    delv_script=${CFM_EDGE_LISTEN_V6_SCRIPT:-/usr/share/cfm/scripts/cfm-edge-listen-v6.sh}
    delv_unit_dir=${CFM_SYSTEMD_UNIT_DIR:-/etc/systemd/system}
    delv_systemctl=${CFM_SYSTEMCTL:-systemctl}

    if [ -n "${CFM_SYSTEMD_UNIT_DIR:-}" ] || [ -d /run/systemd/system ]; then
        delv_reload=0
        for delv_pair in \
            "cfm-edge-listen-v6.service cfm-edge-listen-v6.service" \
            "cfm-edge-listen-v6-dropin.conf cfm-edge.service.d/cfm-listen-v6.conf"; do
            delv_src="$CFM_CONFIG_DIR/${delv_pair%% *}"
            delv_dst="$delv_unit_dir/${delv_pair#* }"
            if [ ! -f "$delv_src" ]; then
                echo "WARNING: CFM edge IPv6 listen: packaged file missing: $delv_src"
                continue
            fi
            if [ -f "$delv_dst" ] &&
                [ "$(sha256sum "$delv_src" 2>/dev/null | awk '{print $1}')" = "$(sha256sum "$delv_dst" 2>/dev/null | awk '{print $1}')" ]; then
                continue
            fi
            mkdir -p "$(dirname "$delv_dst")" 2>/dev/null || true
            if cp -f "$delv_src" "$delv_dst" 2>/dev/null; then
                chmod 0644 "$delv_dst" 2>/dev/null || true
                echo "CFM edge IPv6 listen: deployed $delv_dst"
                delv_reload=1
            else
                echo "WARNING: CFM edge IPv6 listen: failed to deploy $delv_dst"
            fi
        done
        # Angie and OpenResty support are gone: the drop-in older packages put
        # on their units pulls the listen script into a unit CFM no longer
        # knows.
        for delv_old in angie:Angie openresty:OpenResty; do
            delv_stale="$delv_unit_dir/${delv_old%%:*}.service.d/cfm-listen-v6.conf"
            [ -f "$delv_stale" ] || continue
            if rm -f "$delv_stale" 2>/dev/null; then
                rmdir "$delv_unit_dir/${delv_old%%:*}.service.d" 2>/dev/null || true
                echo "CFM edge IPv6 listen: removed $delv_stale (${delv_old#*:} is no longer supported)"
                delv_reload=1
            else
                echo "WARNING: CFM edge IPv6 listen: failed to remove $delv_stale"
            fi
        done
        if [ "$delv_reload" -eq 1 ]; then
            "$delv_systemctl" daemon-reload >/dev/null 2>&1 ||
                echo "WARNING: CFM edge IPv6 listen: systemctl daemon-reload failed; the units apply after the next reload"
        fi
    fi

    if [ -f "$delv_script" ]; then
        sh "$delv_script" deploy || true
    else
        echo "WARNING: CFM edge IPv6 listen: $delv_script missing; the edge stays on IPv4 only"
    fi
    return 0
}

validate_logrotate_config() {
    vlc_dst=$1

    command -v logrotate >/dev/null 2>&1 || return 0

    if logrotate -d "$vlc_dst" >/dev/null 2>&1; then
        echo "CFM logrotate: config validates"
    else
        echo "WARNING: CFM logrotate: logrotate rejected $vlc_dst; rotation may not run"
    fi

    return 0
}

deploy_logrotate_config
CFM_DEPLOY_LOCK=${CFM_DEPLOY_LOCK:-/run/cfm-proxy-config-deploy.lock}
acquire_deploy_lock "$CFM_DEPLOY_LOCK" 300
case $? in
    1)
        echo "WARNING: CFM proxy config: another run of this helper has held $CFM_DEPLOY_LOCK for 5 minutes; not deploying edge configs this time"
        exit 0
        ;;
    2)
        echo "WARNING: CFM proxy config: cannot open the lock $CFM_DEPLOY_LOCK; carrying on without it"
        ;;
esac

if ! ensure_fallback_cert_if_missing; then
    echo "WARNING: CFM proxy config: failed to create fallback self-signed certs; config tests may fail"
fi

# (check_package_proxy_config_deploy.sh loads only the definitions, up to the
# first top-level call, and must not inherit these traps.)
CFM_STAGE_DIR=""
trap cleanup_on_exit EXIT
# Ignore further signals from here on, so none cuts the exit trap short.
trap "trap '' HUP INT TERM PIPE; exit 1" HUP INT TERM
# A closed stdout (e.g. \`apt-get upgrade | tee\` and tee died) must not kill
# the run mid-commit without a rollback: ignore SIGPIPE, a failed echo is
# harmless.
trap '' PIPE

# cfm-edge (chrismfz/cfm-edge), the only edge CFM deploys to: its main config
# is configs/cfm-edge.conf, and its sidecars live in /etc/cfm-edge next to it.
#
# Only once ADOPTED: its live nginx.conf is CFM's (it carries the adoption
# token; install-edge.sh puts it there). A host that merely has the rpm keeps
# the package's placeholder: deploying here would replace it with a config
# that binds the edge ports (a stray `systemctl start cfm-edge` would then
# fight the live edge for them), and the config test would create
# /var/log/cfm-edge/*.log, whose fresh mtime makes edgelog read cfm-edge's
# empty logs instead of the live edge's. An adopted cfm-edge that is not
# running yet is tested all the same, so every file its tests create (here
# and in deploy_edge_listen_v6 below, which tests an unadopted one too) is
# dropped again by drop_test_created_cfmedge_logs.
snapshot_cfmedge_logs
CFMEDGE_BIN=$(find_first_executable cfm-edge /usr/sbin/cfm-edge || true)
# Before any config test: the native WAF engine's drop-in (cfm edge waf on) and
# the country and ASN table's (cfm edge geo on). A cfm-edge that does not know
# cfm_waf_rules or cfm_geo_table (a downgrade) refuses it, which would fail
# every test and reload, so it is moved aside first.
waf_guard_script=${CFM_EDGE_WAF_GUARD_SCRIPT:-/usr/share/cfm/scripts/cfm-edge-waf-guard.sh}
if [ -f "$waf_guard_script" ]; then
    sh "$waf_guard_script" deploy || true
fi
if [ -n "$CFMEDGE_BIN" ] && ! cfmedge_adopted /etc/cfm-edge/nginx.conf; then
    CFMEDGE_NOT_ADOPTED=1
    echo "CFM proxy config: cfm-edge installed but not adopted (its nginx.conf is not CFM's; install-edge.sh adopts it); leaving it unchanged"
elif [ -n "$CFMEDGE_BIN" ]; then
    # Body facts on by default (rules 418 / 419 / 420 read them): only where no
    # decision is on disk (no /etc/cfm-edge/cfm-body.conf; `cfm edge body off`
    # leaves an OFF marker there, which this keeps), cfm-edge has ngx_cfm and
    # runs. It tests the config itself and never reloads: the package reloads
    # the running edge after this deploy (docs/edge-body-facts.md).
    body_cli=${CFM_BODY_DEFAULT_CLI:-$(find_first_executable cfm /usr/bin/cfm /usr/sbin/cfm || true)}
    if [ -n "$body_cli" ]; then
        "$body_cli" edge body default ||
            echo "WARNING: CFM proxy config: cfm edge body default failed (see above); body facts stay as they were"
        # The country and ASN table decides at the edge by default, on the same
        # terms (cfm-edge NATIVE-GEO.md): no /etc/cfm-edge/cfm-geo.conf at all;
        # `cfm edge geo off` leaves an OFF marker there.
        "$body_cli" edge geo default ||
            echo "WARNING: CFM proxy config: cfm edge geo default failed (see above); the geo table stays as it was"
        # The native WAF engine decides CFM's rules by default, on the same terms:
        # no /etc/cfm-edge/cfm-waf.conf at all; `cfm edge waf off` leaves an OFF
        # marker there.
        "$body_cli" edge waf default ||
            echo "WARNING: CFM proxy config: cfm edge waf default failed (see above); the native WAF engine stays as it was"
    fi
    process_engine \
        cfm-edge \
        "$CFMEDGE_BIN" \
        "$CFM_CONFIG_DIR/cfm-edge.conf" \
        /etc/cfm-edge/nginx.conf \
        /etc/cfm-edge \
        cfm-edge.service \
        systemctl\ reload\ cfm-edge
else
    echo "CFM proxy config: cfm-edge not detected; skipping"
fi

# Angie and OpenResty support were removed (2026-12-13): CFM no longer
# deploys their config or reloads them, so a node that still runs one keeps
# the OLD CFM Lua. Say so loudly rather than leave it silently stale
# (CLAUDE.md: a failed edge reload is never silent).
warn_unsupported_edge() {
    wue_label=$1
    wue_unit=$2
    shift 2
    wue_bin=$(find_first_executable "$@" || true)
    if [ -n "$wue_bin" ] || service_is_active "$wue_unit"; then
        echo "################################################################"
        echo "WARNING: CFM proxy config: $wue_label found (${wue_bin:-$wue_unit active}), but CFM no longer supports it:"
        echo "WARNING: its config is NOT deployed and it is NOT reloaded: it keeps running the OLD CFM Lua,"
        echo "WARNING: and a restart would load the NEW Lua against its old, unmaintained config."
        echo "WARNING: move this node to cfm-edge: bash /usr/share/cfm/scripts/install-edge.sh"
        echo "################################################################"
    fi
}
warn_unsupported_edge Angie angie.service angie /usr/sbin/angie /sbin/angie
warn_unsupported_edge OpenResty openresty.service openresty /usr/bin/openresty /usr/local/openresty/bin/openresty /usr/local/openresty/nginx/sbin/nginx

deploy_edge_listen_v6
drop_test_created_cfmedge_logs

print_proxy_config_summary

exit 0
