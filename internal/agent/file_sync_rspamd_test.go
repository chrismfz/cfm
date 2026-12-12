package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rspamdFixture is a syncFixture with mailcow's rspamd custom dir in the temp
// tree and a scripted `docker compose`: serving(n) answers the n-th `rspamc
// stat` (true = rspamd answers); configOut/configErr are what `rspamadm
// configtest` prints and returns.
type rspamdFixture struct {
	*syncFixture
	rsDir     string
	statCalls int
	serving   func(n int) bool
	configOut string
	configErr error
	steps     []string
}

func newRspamdFixture(t *testing.T) *rspamdFixture {
	t.Helper()
	f := &rspamdFixture{syncFixture: newSyncFixture(t), configOut: "syntax OK\n"}
	f.rsDir = filepath.Join(f.root, "rspamd-custom") + "/"
	if err := os.MkdirAll(f.rsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prevDir := rspamdCustomDir
	rspamdCustomDir = f.rsDir
	activePolls = 3
	saRun := runSyncCommand
	runSyncCommand = func(ctx context.Context, argv []string) ([]byte, error) {
		if len(argv) < 5 || argv[0] != "docker" || argv[1] != "compose" || argv[2] != "-f" || argv[3] != mailcowCompose {
			return saRun(ctx, argv)
		}
		switch rest := strings.Join(argv[4:], " "); rest {
		case "exec -T " + rspamdService + " rspamc -t 5 stat":
			f.steps = append(f.steps, "stat")
			n := f.statCalls
			f.statCalls++
			if f.serving == nil || f.serving(n) {
				return []byte("Messages scanned: 1\n"), nil
			}
			return []byte("cannot connect"), errors.New("exit status 1")
		case "exec -T " + rspamdService + " rspamadm configtest":
			f.steps = append(f.steps, "configtest")
			return []byte(f.configOut), f.configErr
		case "restart " + rspamdService:
			f.steps = append(f.steps, "restart")
			return nil, nil
		default:
			t.Fatalf("unexpected docker command %v", argv)
			return nil, nil
		}
	}
	t.Cleanup(func() { rspamdCustomDir = prevDir })
	return f
}

func (f *rspamdFixture) allowed() []string { return append(f.syncFixture.allowed(), f.rsDir) }

func (f *rspamdFixture) stepsAre(t *testing.T, want ...string) {
	t.Helper()
	if strings.Join(f.steps, ",") != strings.Join(want, ",") {
		t.Fatalf("steps %v, want %v", f.steps, want)
	}
}

// Only myip-*.cf directly in the custom dir: the rest of it is mailcow's maps
// (ip_wl.map whitelists senders) and config includes. A refused version is
// parked; an accepted rule file is world-readable (rspamd reads it as its own
// uid inside the container) and gets stat, configtest, restart, stat.
func TestRspamdSyncWritesOnlyMyipRuleFiles(t *testing.T) {
	f := newRspamdFixture(t)
	var st fileSyncState
	refused := []ConfigUpdate{
		f.update(f.rsDir+"ip_wl.map", "0.0.0.0/0\n", rspamdRestartCommand),
		f.update(f.rsDir+"myip-rbl.conf", "rbls {}\n", rspamdRestartCommand),
		f.update(f.rsDir+"sub/myip-a.cf", "score A 1\n", rspamdRestartCommand),
		f.update(f.rsDir+"other.cf", "score A 1\n", rspamdRestartCommand),
		f.update(f.rsDir+"myip-inc.cf", "include /etc/shadow\n", rspamdRestartCommand),
		f.update(f.rsDir+"../rspamd-custom/ip_wl.map", "0.0.0.0/0\n", ""),
	}
	res := st.applyUpdates(context.Background(), refused, f.allowed())
	if len(res.Written) != 0 {
		t.Fatalf("refused file written: %+v", res)
	}
	for _, u := range refused {
		if _, err := os.Stat(u.TargetPath); err == nil {
			t.Errorf("%s written", u.TargetPath)
		}
		if !st.isParked(u.TargetPath, u.Hash) {
			t.Errorf("%s not parked", u.TargetPath)
		}
	}

	f.steps = nil
	res = st.applyUpdates(context.Background(), []ConfigUpdate{
		f.update(f.rsDir+"myip-bank-spoof.cf", "score CFM_BANK_SPOOF 6.0\n", rspamdRestartCommand),
		f.update(f.rsDir+"myip-brand-spoof.cf", "score CFM_BRAND_SPOOF 4.0\n", rspamdRestartCommand),
	}, f.allowed())
	if len(res.Written) != 2 || len(res.Ran) != 1 || res.Ran[0] != actionRestartRspamd || len(res.Failed) != 0 {
		t.Fatalf("%+v", res)
	}
	f.stepsAre(t, "stat", "configtest", "restart", "stat")
	if fi, err := os.Stat(f.rsDir + "myip-bank-spoof.cf"); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v %v", fi, err)
	}
	if f.lintCalls != 0 {
		t.Fatal("ran the spamassassin lint for rspamd files")
	}
}

// configtest that reports the config broken: the old file is put back, the
// new version parked, rspamd not restarted, nothing pending, no backoff.
func TestRspamdSyncConfigtestFailureRollsBack(t *testing.T) {
	f := newRspamdFixture(t)
	f.seed(t, f.rsDir+"myip-brand-spoof.cf", "old\n", 0o644)
	f.configOut, f.configErr = "syntax BAD\n", errors.New("exit status 1")
	var st fileSyncState
	u := f.update(f.rsDir+"myip-brand-spoof.cf", "new\n", rspamdRestartCommand)
	res := st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
	if readFile(t, u.TargetPath) != "old\n" || !st.isParked(u.TargetPath, u.Hash) {
		t.Fatal("not rolled back and parked")
	}
	if len(res.Written) != 0 || len(res.Ran) != 0 || len(st.pendingActions) != 0 || st.rspamdWaiting() {
		t.Fatalf("%+v pending=%v waiting=%v", res, st.pendingActions, st.rspamdWaiting())
	}
	f.stepsAre(t, "stat", "configtest")
}

// A configtest that gives no verdict (docker error, no output) is not the
// file's fault: put back unparked, and rspamd files wait actionRetryEvery,
// with no docker call during the wait.
func TestRspamdSyncConfigtestThatDidNotRunIsNotParked(t *testing.T) {
	for name, set := range map[string]func(*rspamdFixture){
		"docker error": func(f *rspamdFixture) {
			f.configOut, f.configErr = "service \"rspamd-mailcow\" is not running\n", errors.New("exit status 1")
		},
		"no verdict": func(f *rspamdFixture) { f.configOut = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newRspamdFixture(t)
			set(f)
			clock := time.Now()
			prevNow := now
			now = func() time.Time { return clock }
			defer func() { now = prevNow }()
			var st fileSyncState
			u := f.update(f.rsDir+"myip-bank-spoof.cf", "new\n", rspamdRestartCommand)
			res := st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
			if _, err := os.Stat(u.TargetPath); err == nil || st.isParked(u.TargetPath, u.Hash) || len(res.Ran) != 0 {
				t.Fatalf("written/parked/ran: %+v parked=%v", res, st.isParked(u.TargetPath, u.Hash))
			}
			if !st.rspamdWaiting() {
				t.Fatal("no backoff")
			}
			f.steps = nil
			st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
			if len(f.steps) != 0 {
				t.Fatalf("checked rspamd during the backoff: %v", f.steps)
			}
			clock = clock.Add(actionRetryEvery + time.Second)
			f.configOut, f.configErr = "syntax OK\n", nil
			res = st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
			if readFile(t, u.TargetPath) != "new\n" || len(res.Ran) != 1 || st.rspamdWaiting() {
				t.Fatalf("not applied after the backoff: %+v", res)
			}
		})
	}
}

// rspamd not serving before the change: nothing can be validated. The file
// is put back unparked after a single check (no polling), and rspamd files
// wait out the backoff instead of a rewrite and rollback every tick.
func TestRspamdSyncNotServingBacksOff(t *testing.T) {
	f := newRspamdFixture(t)
	f.serving = func(int) bool { return false }
	var st fileSyncState
	u := f.update(f.rsDir+"myip-bank-spoof.cf", "new\n", rspamdRestartCommand)
	res := st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
	if _, err := os.Stat(u.TargetPath); err == nil {
		t.Fatal("new file left in place without a configtest")
	}
	if st.isParked(u.TargetPath, u.Hash) || len(res.Written) != 0 || len(res.Ran) != 0 || !st.rspamdWaiting() {
		t.Fatalf("parked=%v waiting=%v %+v", st.isParked(u.TargetPath, u.Hash), st.rspamdWaiting(), res)
	}
	f.stepsAre(t, "stat")
}

// rspamd that does not serve again after the restart: the new files are
// rolled back and parked and the container is restarted on the old ones.
func TestRspamdSyncRollsBackWhenRspamdStaysDown(t *testing.T) {
	f := newRspamdFixture(t)
	f.seed(t, f.rsDir+"myip-bank-spoof.cf", "old\n", 0o644)
	f.serving = func(n int) bool { return n == 0 || n >= 4 } // up, then down for 3 polls, then up
	var st fileSyncState
	u := f.update(f.rsDir+"myip-bank-spoof.cf", "new\n", rspamdRestartCommand)
	res := st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
	if readFile(t, u.TargetPath) != "old\n" || !st.isParked(u.TargetPath, u.Hash) {
		t.Fatal("not rolled back and parked")
	}
	if len(res.Written) != 0 || len(res.Failed) != 0 || len(st.pendingActions) != 0 {
		t.Fatalf("%+v pending=%v", res, st.pendingActions)
	}
	f.stepsAre(t, "stat", "configtest", "restart", "stat", "stat", "stat", "restart", "stat")
}

// A restart on the old files that fails too stays pending and is retried,
// with its argv, on a later sync.
func TestRspamdSyncFailedRestartIsRetried(t *testing.T) {
	f := newRspamdFixture(t)
	f.seed(t, f.rsDir+"myip-bank-spoof.cf", "old\n", 0o644)
	f.serving = func(n int) bool { return n == 0 }
	var st fileSyncState
	st.applyUpdates(context.Background(), []ConfigUpdate{f.update(f.rsDir+"myip-bank-spoof.cf", "new\n", rspamdRestartCommand)}, f.allowed())
	argv, ok := st.pendingActions[actionRestartRspamd]
	if !ok || strings.Join(argv, " ") != strings.Join(mailcowArgv("restart", rspamdService), " ") {
		t.Fatalf("pending %v", st.pendingActions)
	}
	f.serving, f.steps = nil, nil
	st.actionRetryAt = time.Time{}
	st.retryPendingActions()
	f.stepsAre(t, "restart", "stat")
	if len(st.pendingActions) != 0 {
		t.Fatalf("pending %v", st.pendingActions)
	}
}

// rspamd files are gated whatever command their target names (none
// included), and an rspamd restart named by some other file still runs the
// configtest first.
func TestRspamdSyncGateDoesNotDependOnTheCommand(t *testing.T) {
	f := newRspamdFixture(t)
	f.configOut, f.configErr = "syntax BAD\n", errors.New("exit status 1")
	var st fileSyncState
	u := f.update(f.rsDir+"myip-bank-spoof.cf", "new\n", "")
	st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
	if _, err := os.Stat(u.TargetPath); err == nil || !st.isParked(u.TargetPath, u.Hash) {
		t.Fatal("rspamd file with no command written without configtest")
	}

	f.steps = nil
	res := st.applyUpdates(context.Background(), []ConfigUpdate{f.update(f.other+"cfm.conf", "x=1\n", rspamdRestartCommand)}, f.allowed())
	f.stepsAre(t, "stat", "configtest")
	if len(res.Ran) != 0 || len(res.Written) != 1 {
		t.Fatalf("restarted rspamd on a broken config: %+v", res)
	}
}

// The spamd and rspamd sides do not touch each other's files: a spamd that
// stays down rolls back only the SpamAssassin file.
func TestRspamdSyncSpamdFailureKeepsRspamdFiles(t *testing.T) {
	f := newRspamdFixture(t)
	f.seed(t, f.saDir+"myip.cf", "old\n", 0o644)
	f.active = func(n int) string {
		if n == 0 {
			return "failed"
		}
		return "active"
	}
	var st fileSyncState
	sa := f.update(f.saDir+"myip.cf", "new\n", "systemctl restart spamd")
	rs := f.update(f.rsDir+"myip-bank-spoof.cf", "new\n", rspamdRestartCommand)
	res := st.applyUpdates(context.Background(), []ConfigUpdate{sa, rs}, f.allowed())
	if readFile(t, sa.TargetPath) != "old\n" || !st.isParked(sa.TargetPath, sa.Hash) {
		t.Fatal("spamd file not rolled back")
	}
	if readFile(t, rs.TargetPath) != "new\n" || st.isParked(rs.TargetPath, rs.Hash) {
		t.Fatal("rspamd file rolled back by spamd's failure")
	}
	if len(res.Written) != 1 || res.Written[0] != rs.TargetPath {
		t.Fatalf("written %v", res.Written)
	}
}
