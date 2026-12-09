package agent

// file_sync_rspamd.go — the one non-spamd mail target of the config sync:
// mailcow's rspamd (mymail). Its SpamAssassin plugin loads the same rule files
// cfm-web sends the cPanel nodes (myip-bank-spoof.cf, myip-brand-spoof.cf) from
// mailcow's data/conf/rspamd/custom/ dir, which the rspamd container mounts as
// /etc/rspamd/custom/ (local.d/spamassassin.conf names them with a glob).
//
// Same rules as the spamd side (file_sync_apply.go), for the same reason
// (cfm-web must not be root on the node):
//   - only myip-*.cf files directly in that dir. The rest of it is mailcow's
//     own: ip_wl.map / global_*_whitelist.map would whitelist senders, and
//     *.conf files there are included into rspamd's config.
//   - the one action is a fixed argv: a restart of the container. Before it,
//     and whenever rspamd files changed (whatever command their targets name),
//     gateRspamd checks rspamd is serving and runs `rspamadm configtest` in it.
//     A configtest that reports "syntax BAD" rolls the new files back and
//     parks them, without a restart. After the restart rspamd must answer
//     `rspamc stat` again (a crash-looping container can read "running"):
//     if it does not, the files are rolled back, parked, and the container
//     restarted on the old ones.
//   - rspamd down, or a configtest that could not run (timeout, docker
//     error): nothing is validated, so the new files are put back unparked
//     and rspamd files wait actionRetryEvery (rspamdRetryAt) before the next
//     try, instead of a rewrite and rollback every sync tick.
//   - configtest checks rspamd's config, not each rule: the SpamAssassin
//     module logs a rule whose regexp does not compile and skips it, so a bad
//     rule costs that rule, not the service.

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"cfm/internal/logging"
)

const (
	actionRestartRspamd  = "restart-rspamd-mailcow"
	rspamdService        = "rspamd-mailcow"
	rspamdRestartCommand = "mailcow restart rspamd"
)

// Seams for tests: the mailcow rspamd custom dir and compose file.
var (
	rspamdCustomDir = "/opt/mailcow-dockerized/data/conf/rspamd/custom/"
	mailcowCompose  = "/opt/mailcow-dockerized/docker-compose.yml"
)

// rspamdRuleName is the only file name the sync may write in rspamdCustomDir.
var rspamdRuleName = regexp.MustCompile(`^myip-[a-z0-9][a-z0-9_-]*\.cf$`)

// rspamdIncludeLine: an SA-style include could pull any file the container can
// read into the rule parser; our rule files never need one.
var rspamdIncludeLine = regexp.MustCompile(`(?mi)^[ \t]*include[ \t]`)

func isRspamdFile(p string) bool { return strings.HasPrefix(p, rspamdCustomDir) }

// mustBeReadable: files whose reader drops root (spamd) or runs as another
// uid (rspamd in its container) are written group/other readable.
func mustBeReadable(p string) bool { return isSpamassassinFile(p) || isRspamdFile(p) }

// rspamdContentRefusal says why a file may not be written to rspamdCustomDir,
// or "" when it may.
func rspamdContentRefusal(path, content string) string {
	rel := strings.TrimPrefix(filepath.Clean(path), filepath.Clean(rspamdCustomDir)+"/")
	if !rspamdRuleName.MatchString(rel) {
		return "only myip-*.cf rule files may be distributed to " + rspamdCustomDir +
			" (the rest of the dir is mailcow's maps and config: a whitelist map there would whitelist senders)"
	}
	if rspamdIncludeLine.MatchString(content) {
		return "include lines are not accepted in rspamd rule files"
	}
	return ""
}

// mailcowArgv is `docker compose` on mailcow's project. With -f, compose takes
// the project dir (and its .env, with COMPOSE_PROJECT_NAME) from the file's dir.
func mailcowArgv(args ...string) []string {
	return append([]string{"docker", "compose", "-f", mailcowCompose}, args...)
}

// rspamdServing reports whether rspamd answers `rspamc stat` inside its
// container: running and with its config loaded, which a container that is
// merely up (or crash-looping under restart: always) does not prove.
func rspamdServing() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := runSyncCommand(ctx, mailcowArgv("exec", "-T", rspamdService, "rspamc", "-t", "5", "stat"))
	return err == nil
}

// rspamdServingAfterRestart waits out rspamd's start after a restart.
func rspamdServingAfterRestart() bool {
	for i := 0; i < activePolls; i++ {
		if rspamdServing() {
			return true
		}
		time.Sleep(activePollDelay)
	}
	return false
}

// rspamdConfigtest runs `rspamadm configtest` in the running container. bad:
// it ran and reported the config broken. err without bad: it did not run to a
// verdict (timeout, docker error, container gone).
func rspamdConfigtest() (bad bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), postUpdateTimeout)
	defer cancel()
	out, err := runSyncCommand(ctx, mailcowArgv("exec", "-T", rspamdService, "rspamadm", "configtest"))
	switch {
	case ctx.Err() != nil:
		return false, fmt.Errorf("configtest: %w", ctx.Err())
	case strings.Contains(string(out), "syntax BAD"):
		return true, fmt.Errorf("%s", clipOutput(out))
	case err != nil || !strings.Contains(string(out), "syntax OK"):
		return false, fmt.Errorf("configtest gave no verdict (%v): %s", err, clipOutput(out))
	}
	return false, nil
}

func (st *fileSyncState) rspamdWaiting() bool {
	return !st.rspamdRetryAt.IsZero() && now().Before(st.rspamdRetryAt)
}

// gateRspamd checks rspamd before its files (rs, written by this sync) are
// kept and before a restart. It reports whether the restart may run; when it
// may not, rs are back as they were (parked when configtest refused them).
func (st *fileSyncState) gateRspamd(rs []pendingWrite, restart bool, res *applyResult) bool {
	if len(rs) == 0 && !restart {
		return true
	}
	paths := writtenPaths(rs)
	if st.rspamdWaiting() {
		st.undo(rs, res, false)
		return false
	}
	if !rspamdServing() {
		st.rspamdRetryAt = now().Add(actionRetryEvery)
		logging.LogfAPI("[files] %s is not serving; not changing it (%s), retrying after %s",
			rspamdService, paths, st.rspamdRetryAt.Format(time.RFC3339))
		st.undo(rs, res, false)
		return false
	}
	bad, err := rspamdConfigtest()
	switch {
	case bad:
		logging.LogfAPI("[files] rspamd configtest failed with %s: %v; rolled back, not restarting", paths, err)
		st.undo(rs, res, true)
		return false
	case err != nil:
		st.rspamdRetryAt = now().Add(actionRetryEvery)
		logging.LogfAPI("[files] rspamd configtest did not run (%v); not changing %s, retrying after %s",
			err, paths, st.rspamdRetryAt.Format(time.RFC3339))
		st.undo(rs, res, false)
		return false
	}
	st.rspamdRetryAt = time.Time{}
	return true
}

// undo rolls ws back and drops them from what this sync wrote; park also
// remembers their versions so they are not tried again.
func (st *fileSyncState) undo(ws []pendingWrite, res *applyResult, park bool) {
	if len(ws) == 0 {
		return
	}
	rollback(ws, res)
	for _, w := range ws {
		if park {
			st.parked[w.path] = w.u.Hash
		}
		res.Written = without(res.Written, w.path)
	}
}

func writtenPaths(ws []pendingWrite) string {
	paths := make([]string, 0, len(ws))
	for _, w := range ws {
		paths = append(paths, w.path)
	}
	return strings.Join(paths, ", ")
}
