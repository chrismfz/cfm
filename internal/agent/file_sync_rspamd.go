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
//   - the one action is a fixed argv: configtest inside the running container,
//     then a restart of the container. A configtest that fails rolls the new
//     files back and parks them, without a restart; a container that does not
//     come back rolls them back, parks them and restarts it on the old ones.
//   - with the container down, nothing is validated, so the new files are put
//     back as they were (not parked): the next sync tick sees them differ and
//     tries again.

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

// rspamdRunning reports whether the rspamd container is up, waiting out a
// short start like waitActive does for systemd units.
func rspamdRunning() bool {
	for i := 0; i < activePolls; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		out, err := runSyncCommand(ctx, mailcowArgv("ps", "-q", "--status", "running", rspamdService))
		cancel()
		if err == nil && strings.TrimSpace(string(out)) != "" {
			return true
		}
		time.Sleep(activePollDelay)
	}
	return false
}

// rspamdConfigtest runs `rspamadm configtest` in the running container.
func rspamdConfigtest() error {
	ctx, cancel := context.WithTimeout(context.Background(), postUpdateTimeout)
	defer cancel()
	out, err := runSyncCommand(ctx, mailcowArgv("exec", "-T", rspamdService, "rspamadm", "configtest"))
	if err != nil {
		return fmt.Errorf("%v: %s", err, clipOutput(out))
	}
	return nil
}

// gateRspamd checks the rspamd files this sync wrote before the restart. It
// reports whether the restart should run; when it should not, the files are
// back as they were (parked when configtest refused them).
func (st *fileSyncState) gateRspamd(rs []pendingWrite, res *applyResult) bool {
	if len(rs) == 0 {
		return true
	}
	paths := writtenPaths(rs)
	if !rspamdRunning() {
		logging.LogfAPI("[files] %s is not running; putting %s back and retrying on the next sync", rspamdService, paths)
		st.undo(rs, res, false)
		return false
	}
	if err := rspamdConfigtest(); err != nil {
		logging.LogfAPI("[files] rspamd configtest failed with %s (%v); rolled back, not restarting", paths, err)
		st.undo(rs, res, true)
		return false
	}
	return true
}

// undo rolls ws back and drops them from what this sync wrote; park also
// remembers their versions so they are not tried again.
func (st *fileSyncState) undo(ws []pendingWrite, res *applyResult, park bool) {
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
