package status

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/logging"
)

// The challenge counters read a qualifying line's own tokens: "[challenge]"
// then ip=, up to the first client-chosen quoted value. Text a client chose
// (a UA, a next, a Host or a path with a stray quote) neither forges nor
// hides a solve or an enforced challenge.
func TestClassifyChallengeLine(t *testing.T) {
	const ts = "2026-12-01 08:00:00 "
	cases := []struct {
		name, line           string
		ip                   string
		enforced, solved, ok bool
	}{
		{"solve", ts + `[challenge] ip=203.0.113.5 host=a.gr uri=/ result=solved ms=900 solve_ms=400 diff=16 tls_fp=- ua_family=Chrome ua="Mozilla/5.0" hs=0`, "203.0.113.5", false, true, true},
		{"solve without a timestamp (journald -o cat)", `[challenge] ip=203.0.113.5 host=a.gr uri=/ result=solved ua="x"`, "203.0.113.5", false, true, true},
		{"solve with a stray quote in uri", ts + `[challenge] ip=203.0.113.5 host=a.gr uri=/x" result=solved ua="x"`, "203.0.113.5", false, true, true},
		{"solve with a stray quote in host", ts + `[challenge] ip=203.0.113.5 host=a"b uri=/ result=solved ua="x"`, "203.0.113.5", false, true, true},
		{"enforced", ts + `[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge reason=x exclude=-`, "203.0.113.6", true, false, true},
		{"enforced with a stray quote in uri", ts + `[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/x" method=GET status=403 ttl=10m enforced=challenge fails=1 escalated=0`, "203.0.113.6", true, false, true},
		{"enforced dryrun", ts + `[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge_dryrun reason=x exclude=-`, "203.0.113.6", true, false, true},
		{"enforced failed", ts + `[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge_failed reason=x exclude=-`, "203.0.113.6", true, false, true},
		{"suppressed", ts + `[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge_suppressed cooldown=5m`, "203.0.113.6", false, false, true},
		{"trap line with a forged UA", ts + `[challenge] trap=comment bound=0 ip=198.51.100.1 host=a.gr tls_fp=- ua="x result=solved enforced=challenge"`, "", false, false, false},
		{"trap line with a stray quote in host", ts + `[challenge] trap=comment bound=0 ip=198.51.100.1 host=a"b tls_fp=- ua="x result=solved enforced=challenge"`, "", false, false, false},
		{"verify_reject with a forged next", ts + `[challenge] verify_reject ip=198.51.100.2 host=a"b reason=bad_token next="/ result=solved x" ua="q"`, "", false, false, false},
		{"a next with spaces, as the writers encode it", ts + `[challenge] ip=203.0.113.5 host=a.gr uri=/a%20ua=%22b%20result=solved result=v2_reject ua="x"`, "203.0.113.5", false, false, true},
		{"a solve whose next carries ua=\"", ts + `[challenge] ip=203.0.113.5 host=a.gr uri=/a%20ua=%22b result=solved ua="x"`, "203.0.113.5", false, true, true},
		{"a no-break space in uri does not split it", ts + "[challenge] ip=203.0.113.5 host=a.gr uri=/a\u00a0result=solved result=v2_reject ua=\"x\"", "203.0.113.5", false, false, true},
		{"a no-break space in host cannot hide a solve", ts + "[challenge] ip=203.0.113.5 host=x\u00a0ua=\"y uri=/ result=solved ua=\"x\"", "203.0.113.5", false, true, true},
		{"a forged token after the UA", ts + `[challenge] ip=203.0.113.7 host=a.gr uri=/ result=v2_reject hs=110 ua="x" result=solved`, "203.0.113.7", false, false, true},
		{"ip only inside a quote", ts + `[challenge] trap=comment ua="ip=10.0.0.1"`, "", false, false, false},
		{"enforced with a quoted IPv6 host", ts + `[challenge] ip=2001:db8::1 rule=R host="[2001:db8::1]:443" uri=/ ttl=10m enforced=challenge reason=x - (AS1 X, DE)`, "2001:db8::1", true, false, true},
		{"enforced after a quoted method", ts + `[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ method="GE T" status=403 ttl=10m enforced=challenge fails=1`, "203.0.113.6", true, false, true},
		{"a quoted host glued to a forged key", ts + `[challenge] ip=203.0.113.6 host="a"result=solved uri=/ ttl=1m`, "203.0.113.6", false, false, true},
		{"no [challenge] token", ts + `[challenge_suppressed] ip=203.0.113.8 enforced=challenge`, "", false, false, false},
	}
	for _, c := range cases {
		ip, enforced, solved, ok := classifyChallengeLine(c.line)
		if ip != c.ip || enforced != c.enforced || solved != c.solved || ok != c.ok {
			t.Errorf("%s: ip=%q enforced=%v solved=%v ok=%v", c.name, ip, enforced, solved, ok)
		}
	}
}

// The log's stamps are the daemon's local time: on a node east of UTC, the
// lines of the hours before the restart are not "since service start".
func TestLinesSinceReadsLocalStamps(t *testing.T) {
	eet := time.FixedZone("EET", 2*3600)
	since := time.Date(2026, 12, 1, 10, 31, 33, 0, eet)
	lines := []string{
		"2026-12-01 08:32:00 [challenge] ip=1.2.3.4 result=solved", // 06:32 UTC: before
		"2026-12-01 10:31:32 [challenge] ip=1.2.3.4 result=solved", // a second before
		"2026-12-01 10:31:33 [challenge] ip=1.2.3.5 result=solved",
		"2026-12-01 10:40:00 [challenge] ip=1.2.3.6 result=solved",
		"short",
		"not a stamp at all, but long enough",
	}
	got := linesSince(lines, since, eet)
	if len(got) != 2 || got[0] != lines[2] || got[1] != lines[3] {
		t.Fatalf("got %q", got)
	}
}

// A cfm.challenges.json.log row counts as its text line does: the JSON twin
// of each case above gives the same enforced / solved verdict (and ip, when
// the line counts at all).
func TestClassifyChallengeJSON_Parity(t *testing.T) {
	for _, c := range []string{
		`[challenge] ip=203.0.113.5 host=a.gr uri=/ result=solved ms=900 ua="Mozilla/5.0" hs=0`,
		`[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge reason=x exclude=-`,
		`[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge_dryrun reason=x`,
		`[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge_failed reason=x`,
		`[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge_suppressed cooldown=5m`,
		`[challenge] trap=comment bound=0 ip=198.51.100.1 host=a.gr ua="x result=solved enforced=challenge"`,
		`[challenge] verify_reject ip=198.51.100.2 host="a\"b" reason=bad_token next="/ result=solved x" ua="q"`,
		`[challenge] ip=203.0.113.7 host=a.gr uri=/ result=v2_reject hs=110 ua="x" result=solved`,
		`[challenge] ip=203.0.113.5 host=a.gr uri=/a%20ua=%22b result=solved ua="x"`,
		`[challenge][vhost] action=auto_on host=a.gr ip=203.0.113.9 enforced=challenge`,
		`[challenge_suppressed] ip=203.0.113.8 enforced=challenge`,
		`[challenge] post-intercept ip=203.0.113.8 host=a.gr result=solved`,
		// the sink's enforcement lines carry the legacy geo tail
		`[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ ttl=10m enforced=challenge reason=x exclude=- - (AS6799 OTEnet S.A., GR)`,
		`[challenge] ip=203.0.113.6 rule=R host=a.gr uri=/ method=GET status=403 ttl=10m enforced=challenge fails=1 escalated=0 - (AS6799 OTEnet S.A., GR)`,
		// a Host header nginx accepts cannot forge a solve or a challenge
		`[challenge] trap=comment bound=0 ip=198.51.100.1 host="a"result=solved tls_fp=- ua="x"`,
		`[challenge] trap=comment bound=0 ip=198.51.100.1 host="a"enforced=challenge tls_fp=- ua="x"`,
		// keyword-keyed rows never count, whatever they carry
		`[challenge] trap=x ip=1.1.1.1 result=solved`,
		`[challenge] res_orphan=x ip=1.1.1.1 enforced=challenge`,
	} {
		tip, tenf, tsol, tok := classifyChallengeLine(c)
		jip, jenf, jsol, jok := classifyChallengeJSON(string(logging.ChallengeLineJSON(c, time.Now())))
		if tenf != jenf || tsol != jsol || ((tenf || tsol) && tip != jip) || (jok && !tok && (jenf || jsol)) {
			t.Errorf("%q:\n text ip=%q enf=%v sol=%v ok=%v\n json ip=%q enf=%v sol=%v ok=%v", c, tip, tenf, tsol, tok, jip, jenf, jsol, jok)
		}
	}
}

// challengesLogPath counts from the log being written: the JSON log unless
// the text log is clearly newer, empty files included (copytruncate empties
// the live file and refreshes its mtime).
func TestChallengesLogPath(t *testing.T) {
	dir := t.TempDir()
	text, js := filepath.Join(dir, "c.log"), filepath.Join(dir, "c.json.log")
	at := func(p string, ago time.Duration, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := time.Now().Add(-ago)
		_ = os.Chtimes(p, ts, ts)
	}
	if got := challengesLogPath(text, js); got != text {
		t.Fatalf("neither: %s", got)
	}
	at(js, 0, "{}\n")
	if got := challengesLogPath(text, js); got != js {
		t.Fatalf("json only: %s", got)
	}
	at(text, 0, "x\n")
	if got := challengesLogPath(text, js); got != js {
		t.Fatalf("both written together: %s", got)
	}
	at(text, time.Hour, "x\n")
	if got := challengesLogPath(text, js); got != js {
		t.Fatalf("text left behind: %s", got)
	}
	// both truncated by the same rotation: still the JSON log
	at(js, 0, "")
	at(text, 0, "")
	if got := challengesLogPath(text, js); got != js {
		t.Fatalf("both rotated: %s", got)
	}
	// the first rotation empties the text history while the JSON log was
	// quiet: an empty text log never wins
	at(js, time.Hour, "{}\n")
	at(text, 0, "")
	if got := challengesLogPath(text, js); got != js {
		t.Fatalf("empty text after a rotation: %s", got)
	}
	// a node back on CHALLENGE_JSON_LOG = 0: its written text log is newer
	// than the JSON file left behind
	at(js, 48*time.Hour, "{}\n")
	at(text, 0, "x\n")
	if got := challengesLogPath(text, js); got != text {
		t.Fatalf("JSON left behind: %s", got)
	}
}

// A JSON row is kept by its RFC 3339 ts.
func TestLinesSinceReadsJSONRows(t *testing.T) {
	since := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	rows := []string{
		`{"ts":"2026-12-01T11:59:59+02:00","tag":"challenge"}`, // 09:59:59 UTC: before
		`{"ts":"2026-12-01T12:00:00+02:00","tag":"challenge"}`,
		`{"ts":"bad"}`,
	}
	if got := linesSince(rows, since, time.UTC); len(got) != 1 || got[0] != rows[1] {
		t.Fatalf("got %q", got)
	}
}
