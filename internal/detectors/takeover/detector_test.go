package takeover

import (
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cfm/internal/logins"
)

// The live detector end to end, on temp logs: the first run reads the whole
// access_log to build the history (learn only), a later session from a new
// country with a PHP upload is published once (history row + notifier), the
// store is saved at once with the logs' positions, and a restart resumes
// from them without publishing again.
func TestDetectorEndToEnd(t *testing.T) {
	dir := t.TempDir()
	acc, sess, body := filepath.Join(dir, "access_log"), filepath.Join(dir, "session_log"), filepath.Join(dir, "body_facts.log")
	now := time.Now().UTC()

	// 10 days of home logins, written before the detector ever ran
	var old []string
	for i := 1; i <= 10; i++ {
		at := now.AddDate(0, 0, -i)
		old = append(old, edge(at, ipHome, "shopacct", "GET", fmt.Sprintf("/cpsess%010d/frontend/jupiter/index.html", i)))
	}
	writeLines(t, acc, old)
	writeLines(t, sess, nil)
	writeLines(t, body, nil)

	origGeo := defaultGeo
	defaultGeo = func(ip string) (string, uint) { g := testGeo[ip]; return g.cc, g.asn }
	t.Cleanup(func() { defaultGeo = origGeo })
	var mu sync.Mutex
	var rows, alerts []string
	SetHistorySink(func(typ, sev, key, msg string, when time.Time) bool {
		mu.Lock()
		defer mu.Unlock()
		rows = append(rows, typ+"|"+sev+"|"+key)
		return true
	})
	SetNotifySink(func(f Finding) {
		mu.Lock()
		defer mu.Unlock()
		alerts = append(alerts, f.Severity+"|"+f.Account)
	})
	t.Cleanup(func() { SetHistorySink(nil); SetNotifySink(nil) })
	os.Remove(HistoryPath)

	cfg := DetectorConfig{AccessLog: acc, SessionLog: sess, BodyFactsLog: body}
	d := New(cfg)
	ctx := context.Background()
	if err := d.RunOnce(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if v := d.hist.all("shopacct"); v.PwDays != 10 || v.CCDays["GR"] != 10 {
		t.Fatalf("history not built from the old log: %+v", v)
	}
	if _, err := os.Stat(HistoryPath); err != nil {
		t.Fatalf("the built history was not saved: %v", err)
	}

	// live: a US session uploads PHP
	tok := "cpsess5550000001"
	at := time.Now().UTC()
	appendLines(t, sess, sessionLine(at, "shopacct:abc:create_user_session address=127.0.0.1,app=Whostmgr::API::1::Session,creator=root,method=create_user_session"))
	appendLines(t, acc,
		edge(at, ipThief, "shopacct", "GET", "/"+tok+"/login/?session=shopacct%3aabc%3acreate_user_session%2cff"),
		edge(at.Add(time.Second), ipThief, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
	appendLines(t, body, bodyLine(at.Add(time.Second), ipThief, tok, phpPart))
	if err := d.RunOnce(ctx, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(rows) != 1 || rows[0] != "account_takeover|critical|takeover:shopacct:US" || len(alerts) != 1 {
		t.Fatalf("rows %v alerts %v", rows, alerts)
	}
	mu.Unlock()
	saved, ok, _ := loadHistory(HistoryPath, time.Now())
	if !ok || saved.Pos[acc].Offset == 0 || saved.SavedAt.Before(at.Add(-time.Second)) {
		t.Fatalf("not saved at once after the publish: %+v", saved)
	}
	if err := d.Shutdown(); err != nil {
		t.Fatal(err)
	}

	// a restart resumes at the saved positions: nothing again
	d2 := New(cfg)
	if err := d2.RunOnce(ctx, nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(rows) != 1 || len(alerts) != 1 {
		t.Fatalf("published again after a restart: rows %v alerts %v", rows, alerts)
	}
	_ = d2.Shutdown()
}

// No access_log (not a cPanel node): the ssh and FTP logins still count.
func TestDetectorNoCPanel(t *testing.T) {
	os.Remove(HistoryPath)
	t.Cleanup(func() { os.Remove(HistoryPath) })
	logins.Take()
	origGeo := defaultGeo
	defaultGeo = func(ip string) (string, uint) { g := testGeo[ip]; return g.cc, g.asn }
	t.Cleanup(func() { defaultGeo = origGeo })
	d := New(DetectorConfig{AccessLog: filepath.Join(t.TempDir(), "absent"), Engine: Config{SSH: true}})
	logins.Report(logins.Event{At: time.Now().Add(-20 * time.Minute), Service: logins.SSH, User: "deploy", IP: ipHome, Method: "password"})
	if err := d.RunOnce(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if d.hist.all("deploy").CCDays["GR"] != 1 {
		t.Fatalf("not learned: %+v", d.hist.Accounts)
	}
	if err := d.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if h, ok, _ := loadHistory(HistoryPath, time.Now()); !ok || h.Accounts["deploy"] == nil {
		t.Fatalf("not saved: %+v %v", h, ok)
	}
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	s := ""
	if len(lines) > 0 {
		s = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(strings.Join(lines, "\n") + "\n"); err != nil {
		t.Fatal(err)
	}
}

// The first run reads the monthly archives within HISTORY_DAYS (oldest
// first), skipping older ones and one that is not gzip, then the live log.
func TestDetectorSeedsFromArchives(t *testing.T) {
	dir := t.TempDir()
	arcDir := filepath.Join(dir, "archive")
	if err := os.Mkdir(arcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	writeGz := func(name string, mod time.Time, lines []string) {
		t.Helper()
		var b strings.Builder
		zw := gzip.NewWriter(&nopWriter{&b})
		zw.Write([]byte(strings.Join(lines, "\n") + "\n"))
		zw.Close()
		p := filepath.Join(arcDir, name)
		if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	var month []string
	for i := 40; i < 45; i++ {
		month = append(month, edge(now.AddDate(0, 0, -i), ipHome, "shopacct", "GET", fmt.Sprintf("/cpsess%010d/frontend/jupiter/index.html", i)))
	}
	writeGz("access_log-11-2026.gz", now.AddDate(0, 0, -39), month)
	writeGz("access_log-11-2024.gz", now.AddDate(-2, 0, 0), []string{edge(now.AddDate(-2, 0, 0), ipThief, "shopacct", "GET", "/cpsess9000000000/")})
	if err := os.WriteFile(filepath.Join(arcDir, "access_log-10-2026.gz"), []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	acc := filepath.Join(dir, "access_log")
	writeLines(t, acc, []string{edge(now.AddDate(0, 0, -1), ipHome2, "shopacct", "GET", "/cpsess1000000001/frontend/jupiter/index.html")})
	os.Remove(HistoryPath)
	t.Cleanup(func() { os.Remove(HistoryPath) })
	origGeo := defaultGeo
	defaultGeo = func(ip string) (string, uint) { g := testGeo[ip]; return g.cc, g.asn }
	t.Cleanup(func() { defaultGeo = origGeo })

	d := New(DetectorConfig{AccessLog: acc, ArchiveDir: arcDir, MaxLinesPerRun: 2})
	ctx := context.Background()
	for i := 0; i < 20 && (d.seeding || !d.loaded); i++ {
		if _, err := os.Stat(HistoryPath); err == nil {
			t.Fatal("saved before the history was built")
		}
		if err := d.RunOnce(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	if d.seeding {
		t.Fatal("still seeding after 20 runs")
	}
	v := d.hist.all("shopacct")
	if v.PwDays != 6 || v.CCDays["GR"] != 6 || v.CCDays["US"] != 0 {
		t.Fatalf("history: %+v", v)
	}
	if _, err := os.Stat(HistoryPath); err != nil {
		t.Fatalf("not saved once built: %v", err)
	}
	_ = d.Shutdown()
}

type nopWriter struct{ b *strings.Builder }

func (w *nopWriter) Write(p []byte) (int, error) { return w.b.Write(p) }
