package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rspamdFixture is a syncFixture with mailcow's rspamd custom dir in the temp
// tree and a scripted `docker compose`: running(n) answers the n-th `ps`
// (true = the container is up), configtest the `rspamadm configtest`.
type rspamdFixture struct {
	*syncFixture
	rsDir      string
	psCalls    int
	running    func(n int) bool
	configtest error
	steps      []string // "ps", "configtest", "restart", in order
}

func newRspamdFixture(t *testing.T) *rspamdFixture {
	t.Helper()
	f := &rspamdFixture{syncFixture: newSyncFixture(t)}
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
		case "ps -q --status running " + rspamdService:
			f.steps = append(f.steps, "ps")
			n := f.psCalls
			f.psCalls++
			if f.running == nil || f.running(n) {
				return []byte("4f2a\n"), nil
			}
			return nil, nil
		case "exec -T " + rspamdService + " rspamadm configtest":
			f.steps = append(f.steps, "configtest")
			if f.configtest != nil {
				return []byte("syntax error"), f.configtest
			}
			return []byte("syntax OK\n"), nil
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
// uid inside the container) and gets configtest, then the restart.
func TestRspamdSyncWritesOnlyMyipRuleFiles(t *testing.T) {
	f := newRspamdFixture(t)
	var st fileSyncState
	refused := []ConfigUpdate{
		f.update(f.rsDir+"ip_wl.map", "0.0.0.0/0\n", rspamdRestartCommand),
		f.update(f.rsDir+"myip-rbl.conf", "rbls {}\n", rspamdRestartCommand),
		f.update(f.rsDir+"sub/myip-a.cf", "score A 1\n", rspamdRestartCommand),
		f.update(f.rsDir+"other.cf", "score A 1\n", rspamdRestartCommand),
		f.update(f.rsDir+"myip-inc.cf", "include /etc/shadow\n", rspamdRestartCommand),
	}
	res := st.applyUpdates(context.Background(), refused, f.allowed())
	if len(res.Written) != 0 || len(f.steps) != 0 {
		t.Fatalf("refused file reached rspamd: %+v steps=%v", res, f.steps)
	}
	for _, u := range refused {
		if _, err := os.Stat(u.TargetPath); err == nil {
			t.Errorf("%s written", u.TargetPath)
		}
		if !st.isParked(u.TargetPath, u.Hash) {
			t.Errorf("%s not parked", u.TargetPath)
		}
	}

	res = st.applyUpdates(context.Background(), []ConfigUpdate{
		f.update(f.rsDir+"myip-bank-spoof.cf", "score CFM_BANK_SPOOF 6.0\n", rspamdRestartCommand),
		f.update(f.rsDir+"myip-brand-spoof.cf", "score CFM_BRAND_SPOOF 4.0\n", rspamdRestartCommand),
	}, f.allowed())
	if len(res.Written) != 2 || len(res.Ran) != 1 || res.Ran[0] != actionRestartRspamd || len(res.Failed) != 0 {
		t.Fatalf("%+v", res)
	}
	f.stepsAre(t, "ps", "configtest", "restart", "ps")
	if fi, err := os.Stat(f.rsDir + "myip-bank-spoof.cf"); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v %v", fi, err)
	}
	if f.lintCalls != 0 {
		t.Fatal("ran the spamassassin lint for rspamd files")
	}
}

// A configtest that fails puts the old file back, parks the new version and
// does not restart rspamd.
func TestRspamdSyncConfigtestFailureRollsBack(t *testing.T) {
	f := newRspamdFixture(t)
	f.seed(t, f.rsDir+"myip-brand-spoof.cf", "old\n", 0o644)
	f.configtest = errors.New("exit status 1")
	var st fileSyncState
	u := f.update(f.rsDir+"myip-brand-spoof.cf", "new\n", rspamdRestartCommand)
	res := st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
	if readFile(t, u.TargetPath) != "old\n" || !st.isParked(u.TargetPath, u.Hash) {
		t.Fatal("not rolled back and parked")
	}
	if len(res.Written) != 0 || len(res.Ran) != 0 || len(st.pendingActions) != 0 {
		t.Fatalf("%+v pending=%v", res, st.pendingActions)
	}
	f.stepsAre(t, "ps", "configtest")
}

// With the container down nothing can be validated: the new file is put back
// but not parked, so the next sync tick tries again.
func TestRspamdSyncContainerDownRetriesLater(t *testing.T) {
	f := newRspamdFixture(t)
	f.running = func(int) bool { return false }
	var st fileSyncState
	u := f.update(f.rsDir+"myip-bank-spoof.cf", "new\n", rspamdRestartCommand)
	res := st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
	if _, err := os.Stat(u.TargetPath); err == nil {
		t.Fatal("new file left in place without a configtest")
	}
	if st.isParked(u.TargetPath, u.Hash) || len(res.Written) != 0 || len(res.Ran) != 0 {
		t.Fatalf("parked=%v %+v", st.isParked(u.TargetPath, u.Hash), res)
	}
	f.stepsAre(t, "ps", "ps", "ps")
}

// rspamd that does not come back after the restart: the new files are rolled
// back and parked and the container is restarted on the old ones.
func TestRspamdSyncRollsBackWhenRspamdStaysDown(t *testing.T) {
	f := newRspamdFixture(t)
	f.seed(t, f.rsDir+"myip-bank-spoof.cf", "old\n", 0o644)
	f.running = func(n int) bool { return n == 0 || n >= 4 } // up, then down for 3 polls, then up
	var st fileSyncState
	u := f.update(f.rsDir+"myip-bank-spoof.cf", "new\n", rspamdRestartCommand)
	res := st.applyUpdates(context.Background(), []ConfigUpdate{u}, f.allowed())
	if readFile(t, u.TargetPath) != "old\n" || !st.isParked(u.TargetPath, u.Hash) {
		t.Fatal("not rolled back and parked")
	}
	if len(res.Written) != 0 || len(res.Failed) != 0 || len(st.pendingActions) != 0 {
		t.Fatalf("%+v pending=%v", res, st.pendingActions)
	}
	f.stepsAre(t, "ps", "configtest", "restart", "ps", "ps", "ps", "restart", "ps")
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
