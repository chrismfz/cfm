package webdetector

import (
	"context"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/edgeban"
	"cfm/internal/edgetables"
)

func edgeTablesBridge(t *testing.T) (*NginxBridge, func() *edgetables.Tables) {
	t.Helper()
	path := filepath.Join(t.TempDir(), edgetables.FileName)
	edgeTables = edgeTablesState{}
	t.Cleanup(func() { edgeTables = edgeTablesState{} })
	b := NewNginxBridge("/tmp/edge-tables-test.sock", "tok", time.Minute, time.Minute)
	return b, func() *edgetables.Tables {
		t.Helper()
		now := time.Now()
		if !b.writeEdgeTables(context.Background(), path, b.edgeTablesMark(), now) {
			t.Fatal("not written")
		}
		tb, err := edgetables.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return tb
	}
}

// The file has what each feed gives the edge's Lua, and its number goes up
// only when a list changed.
func TestEdgeTablesAreTheFeeds(t *testing.T) {
	resetClientDeny(t)
	installEdgeBans(t, "203.0.113.7", "2001:db8:1:2::9")
	b, write := edgeTablesBridge(t)
	until := time.Now().Add(time.Hour)
	SetFingerprintPolicies([]FingerprintPolicy{
		{ID: "deadbeef", Kind: "tls", Action: "challenge_v2", Confirm: true, ExpiresAt: until},
		{ID: "0a0a0a0a", Kind: "tls", Action: "deny"},
		{ID: "0b0b0b0b", Kind: "tls", Action: "deny", ExpiresAt: time.Now().Add(-time.Hour)},
		{ID: "RU", Kind: "country", Action: "deny", ExpiresAt: until},
		{ID: "64500", Kind: "asn", Action: "challenge"},
		{ID: "198.51.100.0/24", Kind: "ip", Action: "deny"},
	})
	ConfigureFingerprintPolicyEnforcement(true, []string{"0A0A0A0A"})
	b.setVhostLockdowns(map[string]time.Time{"example.com": until, "old.example": time.Now().Add(-time.Minute)})
	b.mu.Lock()
	b.revokeClearanceLocked("192.0.2.8", until, time.Now())
	b.mu.Unlock()
	ua := []UAEmergencyRule{{UA: "badbot", Action: UAActionBlock, ExpiresAt: until}}
	b.ListUAEmergency = func() []UAEmergencyRule { return ua }

	tb := write()
	_, r, _ := pollEdgeBan(t, b, url.Values{}, "tok")
	if len(r.IPs) != 2 || !maps.Equal(tb.Bans.Until, r.IPs) || tb.Bans.Mode.String() != r.Mode {
		t.Errorf("bans %+v, the feed %+v", tb.Bans, r)
	}
	_, d := clientDenyFeed(t, b, "")
	if len(d.Country) != 1 || !maps.Equal(tb.Denies.Country, d.Country) || !maps.Equal(tb.Denies.ASN, d.ASN) || !maps.Equal(tb.Denies.Net, d.Net) || tb.Denies.Mode.String() != d.Mode {
		t.Errorf("denies %+v, the feed %+v", tb.Denies, d)
	}
	if p := tb.Policies.ByID; len(p) != 1 || p["deadbeef"] != (edgetables.Policy{Action: "challenge_v2", Confirm: true, Until: until.Unix()}) {
		t.Errorf("policies %+v", p)
	}
	if h := tb.Lockdown.Until; len(h) != 1 || h["example.com"] != until.Unix() {
		t.Errorf("lockdown %+v", h)
	}
	if u := tb.Revoked.Until["192.0.2.8"]; u < until.Unix() || u > until.Unix()+1 {
		t.Errorf("clearance taken back until %d", u)
	}
	if u := tb.UA.Rules["badbot"]; u != (edgetables.UARule{Action: "block", Until: until.Unix()}) {
		t.Errorf("user agent %+v", u)
	}
	if tb.Seq != 1 {
		t.Errorf("content %d", tb.Seq)
	}

	// Each change moves the mark (the loop writes) and the number.
	mark := func() edgeTablesMark { return b.edgeTablesMark() }
	b.setVhostLockdowns(map[string]time.Time{"example.com": until})
	m, seq := mark(), tb.Seq
	b.setVhostLockdowns(map[string]time.Time{"example.com": until}) // again on every tick
	if m != mark() || write().Seq != seq {
		t.Error("a renewal counts as a change")
	}
	for _, c := range []struct {
		name   string
		change func()
	}{
		{"ban", func() { edgeban.Ban(net.ParseIP("203.0.113.8"), nil, "waf_security", false) }},
		{"unban", func() { edgeban.Unban("203.0.113.7") }},
		{"policies", func() { SetFingerprintPolicies(nil) }},
		{"fp off", func() { ConfigureFingerprintPolicyEnforcement(false, nil) }},
		{"deny log", func() { SetEdgeClientDenyMode("log") }},
		{"lockdown", func() { b.setVhostLockdowns(nil) }},
		{"solved", func() { b.mu.Lock(); b.unrevokeClearanceLocked("192.0.2.8"); b.mu.Unlock() }},
		{"ua", func() { ua = nil }},
	} {
		name := c.name
		c.change()
		if n := mark(); n == m {
			t.Errorf("%s: the mark did not move", name)
		} else {
			m = n
		}
		tb = write()
		if tb.Seq != seq+1 {
			t.Errorf("%s: content %d after %d", name, tb.Seq, seq)
		}
		seq = tb.Seq
	}
	if _, there := tb.Bans.Until["203.0.113.7"]; there || len(tb.Bans.Until) != 2 {
		t.Errorf("bans at the end %v", tb.Bans.Until)
	}
	if tb.Policies.Mode != edgetables.Off || tb.Denies.Mode != edgetables.Log {
		t.Errorf("modes %v, %v", tb.Policies.Mode, tb.Denies.Mode)
	}
}

// A restarted daemon knows no ban and no policy for a while: the file keeps
// the last ones, with the time they were confirmed. A store cleared (nft
// disabled) empties them.
func TestEdgeTablesOverARestart(t *testing.T) {
	resetClientDeny(t)
	installEdgeBans(t, "203.0.113.7")
	_, write := edgeTablesBridge(t)
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "deadbeef", Kind: "tls", Action: "deny"}, {ID: "RU", Kind: "country", Action: "deny"}})
	first := write()

	path := edgeTables.path
	edgeTables = edgeTablesState{} // the new process
	edgeban.SetDefault(edgeban.New(""))
	fpPolicies.mu.Lock()
	fpPolicies.byID, fpPolicies.byCountry, fpPolicies.lastSet = nil, nil, time.Time{}
	noteClientDeniesLocked()
	fpPolicies.mu.Unlock()
	b := NewNginxBridge("/tmp/edge-tables-test.sock", "tok", time.Minute, time.Minute)
	later := time.Now().Add(5 * time.Second)
	again := func() *edgetables.Tables {
		t.Helper()
		if !b.writeEdgeTables(context.Background(), path, b.edgeTablesMark(), later) {
			t.Fatal("not written")
		}
		tb, err := edgetables.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return tb
	}
	tb := again()
	if _, ok := tb.Bans.Until["203.0.113.7"]; !ok || len(tb.Denies.Country) != 1 || len(tb.Policies.ByID) != 1 {
		t.Fatalf("lost over the restart: %+v %+v %+v", tb.Bans, tb.Denies, tb.Policies)
	}
	if tb.Bans.Confirmed != first.Bans.Confirmed || tb.Policies.Confirmed != first.Policies.Confirmed || tb.Lockdown.Confirmed != later.Unix() {
		t.Errorf("confirmed %d, %d, %d", tb.Bans.Confirmed, tb.Policies.Confirmed, tb.Lockdown.Confirmed)
	}
	if tb.Seq != first.Seq {
		t.Errorf("content %d after %d", tb.Seq, first.Seq)
	}
	// An id the operator exempted before the restart is out at once.
	ConfigureFingerprintPolicyEnforcement(true, []string{"deadbeef"})
	if tb = again(); len(tb.Policies.ByID) != 0 || tb.Policies.Confirmed != first.Policies.Confirmed {
		t.Errorf("an exempted id is kept: %+v", tb.Policies)
	}

	SetFingerprintPolicies(nil)
	installEdgeBans(t, "203.0.113.9")
	tb = again()
	if len(tb.Policies.ByID)+len(tb.Denies.Country) != 0 {
		t.Error("an empty pull disarms")
	}
	if tb = again(); len(tb.Bans.Until) != 1 || tb.Bans.Confirmed != later.Unix() {
		t.Errorf("after the reconcile: %+v", tb.Bans)
	}
	edgeban.Default().Clear()
	if tb = again(); len(tb.Bans.Until) != 0 || tb.Bans.Confirmed != later.Unix() {
		t.Errorf("cleared: %+v", tb.Bans)
	}
}

// The loop writes while the bridge serves and not after; a damaged file is
// made anew; a retired bridge writes nothing over its successor's.
func TestEdgeTablesLoop(t *testing.T) {
	resetClientDeny(t)
	t.Cleanup(SetDefaultDirsForTest(t.TempDir()))
	wanted := edgeTablesWanted
	edgeTablesWanted = func() bool { return true }
	t.Cleanup(func() { edgeTablesWanted = wanted })
	b, _ := edgeTablesBridge(t)
	path := defaultStatePath(edgetables.FileName)
	if err := os.WriteFile(path, []byte("CFMTAB01 cut short"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.runEdgeTables(ctx) }()
	var err error
	for range 100 {
		time.Sleep(50 * time.Millisecond)
		if _, err = edgetables.Load(path); err == nil {
			break
		}
	}
	cancel()
	<-done
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, %v", fi.Mode(), err)
	}
	if b.writeEdgeTables(ctx, path, edgeTablesMark{}, time.Now()) {
		t.Error("a retired bridge wrote")
	}
	if l, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".edge-tables-*")); len(l) != 0 {
		t.Errorf("left behind: %v", l)
	}
}

// Writing the file never builds the list the Lua's polls get: built here, for a
// size the edge had not reported, the first poll got a shorter one.
func TestEdgeTablesLeaveTheFeedAlone(t *testing.T) {
	resetClientDeny(t)
	installEdgeBans(t, "203.0.113.7")
	b, write := edgeTablesBridge(t)
	if tb := write(); len(tb.Bans.Until) != 1 {
		t.Fatalf("%+v", tb.Bans)
	}
	if j := &b.edgeBanJournal; j.published != nil || j.epoch != "" || !j.lastPoll.IsZero() {
		t.Errorf("the feed's journal was built: %+v", j.published)
	}
}

// One failure is one log line, whatever the temp file was called.
func TestEdgeTablesErrCause(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gone")
	a, b := installEdgeTables(filepath.Join(dir, "x"), nil), installEdgeTables(filepath.Join(dir, "x"), nil)
	if a == nil || a.Error() == b.Error() || errCause(a) != errCause(b) {
		t.Errorf("%v\n%v\n%s", a, b, errCause(a))
	}
}

// A daemon that cannot write its file (here: its directory is gone) writes the
// spare, so an unban reaches the edge then too; once the file can be written
// again the spare goes.
func TestEdgeTablesSpare(t *testing.T) {
	resetClientDeny(t)
	installEdgeBans(t, "203.0.113.7", "203.0.113.8")
	b, _ := edgeTablesBridge(t)
	old := edgeTablesSpare
	t.Cleanup(func() { edgeTablesSpare = old })
	dir, now := t.TempDir(), time.Now()
	path := filepath.Join(dir, "state", edgetables.FileName)
	edgeTablesSpare = filepath.Join(dir, "spare.bin")
	write := func() bool { return b.writeEdgeTables(context.Background(), path, b.edgeTablesMark(), now) }
	newest := func(spare bool, seq uint64, bans int) {
		t.Helper()
		tb, isSpare, err := edgetables.Newest(path, edgeTablesSpare)
		if err != nil || isSpare != spare || tb.Seq != seq || len(tb.Bans.Until) != bans {
			t.Fatalf("spare %v, %+v, %v", isSpare, tb, err)
		}
	}
	if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if !write() {
		t.Fatal("not written")
	}
	newest(false, 1, 2)

	away := filepath.Join(dir, "away")
	if err := os.Rename(filepath.Dir(path), away); err != nil {
		t.Fatal(err)
	}
	edgeban.Unban("203.0.113.7")
	now = now.Add(2 * time.Second)
	if !write() {
		t.Fatal("the spare is not written")
	}
	if err := os.Rename(away, filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	newest(true, 2, 1) // the old file is there too

	now = now.Add(2 * time.Second)
	if !write() {
		t.Fatal("not written")
	}
	newest(false, 2, 1)
	if _, err := os.Stat(edgeTablesSpare); !os.IsNotExist(err) {
		t.Errorf("the spare stays: %v", err)
	}

	// neither can be written: the loop comes back
	edgeTablesSpare = filepath.Join(dir, "none", "s")
	if err := os.RemoveAll(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if write() {
		t.Error("written nowhere")
	}
}
