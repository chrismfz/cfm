package webdetector

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// muteStdout runs fn with os.Stdout discarded (the usage texts).
func muteStdout(t *testing.T, fn func()) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, r); close(done) }()
	os.Stdout = w
	defer func() {
		os.Stdout = old
		w.Close()
		<-done
	}()
	fn()
}

// Every `cfm webtop`, `cfm bots` and API-backed `cfm clam` command line
// answers -h, --help and help with its usage and makes no API call. Found
// 2026-11-23 (the survey after `webtop challenge add --help`): `bots block
// --help` installed an emergency rule for UA "--help", `webtop history prune
// --help` pruned 30 days, `waf clear`, `http3 enable|disable`, `rules remove`,
// `challenge-access remove` and `tokens revoke` POSTed with "--help" as the
// target, `clam sigignore add help` added the pattern "help", and the views
// (`analyze`, `ip`, `source`, …) fetched "--help".
func TestCLIHelpWordsMakeNoAPICall(t *testing.T) {
	var calls atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		t.Errorf("API call on a help word: %s %s", r.Method, r.URL)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()

	webtop := [][]string{
		{}, {"analyze"}, {"hot"}, {"ip-top"}, {"text"}, {"long"}, {"live"}, {"source"}, {"user-info"},
		{"ip"}, {"ips"}, {"top"}, {"example.com"},
		{"challenge"}, {"challenge", "add"}, {"challenge", "remove"}, {"challenge", "status"},
		{"challenge", "tier"}, {"challenge", "lockdown"}, {"challenge", "exclude"}, {"challenge", "events"},
		{"challenge", "host"},
		{"attack"}, {"attack", "on"}, {"attack", "off"},
		{"waf"}, {"waf", "set"}, {"waf", "clear"}, {"waf", "status"}, {"waf", "profiles"},
		{"waf", "exclude"}, {"waf", "engine"}, {"waf", "rules"}, {"waf", "hit-rates"},
		{"rules"}, {"rules", "list"}, {"rules", "get"}, {"rules", "add"}, {"rules", "update"},
		{"rules", "remove"}, {"rules", "simulate"}, {"rules", "export"}, {"rules", "import"},
		{"http3"}, {"http3", "list"}, {"http3", "enable"}, {"http3", "disable"},
		{"challenge-access"}, {"challenge-access", "get"}, {"challenge-access", "add"},
		{"challenge-access", "update"}, {"challenge-access", "remove"}, {"challenge-access", "simulate"},
		{"site-cache"}, {"site-cache", "get"}, {"site-cache", "set"}, {"site-cache", "off"},
		{"site-cache", "remove"}, {"site-cache", "purge"}, {"site-cache", "stats"},
		{"site-cache", "candidates"}, {"site-cache", "trial"},
		{"history"}, {"history", "events"}, {"history", "summary"}, {"history", "outcomes"},
		{"history", "prune"}, {"history", "truncate"}, {"history", "waf-by-rule"}, {"history", "overview"},
		{"tokens"}, {"tokens", "list"}, {"tokens", "create"}, {"tokens", "revoke"}, {"tokens", "me"},
		{"clam"}, {"clam", "override"}, {"clam", "override", "add"}, {"clam", "sigignore"},
		{"clam", "sigignore", "add"}, {"clam", "sigignore", "remove"}, {"clam", "infections"},
	}
	bots := [][]string{{}, {"top"}, {"list"}, {"drill"}, {"block"}, {"throttle"}, {"remove"}, {"live"}}
	clamAPI := map[string]func(string, []string) error{
		"override":   RunClamOverride,
		"mode":       RunClamMode,
		"sigignore":  RunClamSigIgnore,
		"infections": RunClamInfections,
	}
	clamSubs := [][]string{{}, {"add"}, {"remove"}, {"list"}}

	check := func(label string, err error) {
		t.Helper()
		if err != nil && !strings.Contains(err.Error(), "usage") {
			t.Errorf("%s: err=%v, want the usage", label, err)
		}
		if n := calls.Swap(0); n != 0 {
			t.Errorf("%s: %d API call(s)", label, n)
		}
	}
	muteStdout(t, func() {
		for _, h := range []string{"-h", "--help", "help"} {
			for _, p := range webtop {
				args := append(append([]string{}, p...), h)
				check("webtop "+strings.Join(args, " "), RunWebTop(ts.URL, args))
			}
			for _, p := range bots {
				args := append(append([]string{}, p...), h)
				check("bots "+strings.Join(args, " "), RunBots(ts.URL, args))
			}
			for name, fn := range clamAPI {
				for _, p := range clamSubs {
					args := append(append([]string{}, p...), h)
					check("clam "+name+" "+strings.Join(args, " "), fn(ts.URL, args))
				}
			}
		}
		// A help flag later on the line is still a help request
		// (`history prune --days 7 --help` pruned).
		for _, args := range [][]string{
			{"history", "prune", "--days", "7", "--help"},
			{"history", "prune", "--days", "7", "help"},
			{"waf", "clear", "example.com", "help"},
			{"http3", "enable", "example.com", "help"},
			{"tokens", "revoke", "abc", "help"},
			// The families that answer their own help: a trailing help word
			// armed, removed or purged the host it followed.
			{"challenge", "add", "example.com", "--help"},
			{"challenge", "add", "example.com", "--ttl", "30m", "help"},
			{"challenge", "remove", "example.com", "--help"},
			{"challenge", "tier", "example.com", "v2", "-h"},
			{"attack", "on", "example.com", "--help"},
			{"site-cache", "set", "example.com", "--micro", "off", "--help"},
			{"site-cache", "purge", "example.com", "--help"},
			{"site-cache", "off", "example.com", "help"},
			{"site-cache", "trial", "example.com", "--help"},
			{"rules", "remove", "5", "--help"},
			{"challenge-access", "remove", "5", "help"},
			{"waf", "exclude", "add", "/p/", "--help"},
			{"waf", "clear", "example.com", "--help"},
			{"bots", "block", "curl", "--ttl", "30m", "-h"},
		} {
			if args[0] == "bots" {
				check(strings.Join(args, " "), RunBots(ts.URL, args[1:]))
				continue
			}
			check("webtop "+strings.Join(args, " "), RunWebTop(ts.URL, args))
		}
	})
}

// (e) `cfm webtop challenge tier …` was removed with the tier pins
// (2026-12-07): every form returns the retired error and makes no API call;
// a help word prints it and returns nil (the {"challenge","tier"} rows above).
func TestChallengeTierRetired(t *testing.T) {
	var calls atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()
	muteStdout(t, func() {
		for _, args := range [][]string{
			{"challenge", "tier"},
			{"challenge", "tier", "list"},
			{"challenge", "tier", "example.com", "v1"},
			{"challenge", "tier", "example.com", "auto", "--ttl", "1h"},
		} {
			err := RunWebTop(ts.URL, args)
			if err == nil || err.Error() != challengeTierRetired {
				t.Errorf("%v: err=%v, want the retired error", args, err)
			}
		}
		if err := RunWebTop(ts.URL, []string{"challenge", "tier", "--help"}); err != nil {
			t.Errorf("tier --help: %v", err)
		}
	})
	if n := calls.Load(); n != 0 {
		t.Fatalf("challenge tier made %d API call(s)", n)
	}
}

// (e) `challenge add --rung X` from an older script is consumed, not taken
// for an unknown argument: the value goes to the daemon (which refuses a
// typo and answers a v1 with rung_note) and the note is printed.
func TestChallengeAddConsumesRung(t *testing.T) {
	var got []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Query().Get("rung"))
		_, _ = w.Write([]byte(`{"host":"example.com","status":"active","ttl":"30m0s","reason":"manual","rung":"v2","rung_note":"` + rungRetiredNote + `"}`))
	}))
	defer ts.Close()
	out := captureCLIStdout(t, func() {
		for _, args := range [][]string{
			{"challenge", "add", "example.com", "--rung", "v1"},
			{"challenge", "add", "example.com", "--rung=v1", "--ttl", "1h"},
		} {
			if err := RunWebTop(ts.URL, args); err != nil {
				t.Errorf("%v: %v", args, err)
			}
		}
	})
	if len(got) != 2 || got[0] != "v1" || got[1] != "v1" {
		t.Fatalf("rung sent: %q", got)
	}
	if strings.Count(out, "note: "+rungRetiredNote) != 2 || strings.Contains(out, "rung=") {
		t.Fatalf("output: %q", out)
	}
}

// captureCLIStdout runs fn and returns what it wrote to os.Stdout.
func captureCLIStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	done := make(chan struct{})
	go func() { _, _ = io.Copy(&buf, r); close(done) }()
	os.Stdout = w
	fn()
	os.Stdout = old
	w.Close()
	<-done
	return buf.String()
}
