package logging

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func convLine(t *testing.T, line string) map[string]any {
	t.Helper()
	var m map[string]any
	b := ChallengeLineJSON(line, time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC))
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("bad JSON %s for %q: %v", b, line, err)
	}
	if m["ts"] != "2026-12-09T10:00:00Z" {
		t.Fatalf("ts: %v", m["ts"])
	}
	delete(m, "ts")
	return m
}

// The shapes the challenges log carries, one each: an outcome, a keyword
// line, tags with a sub, a trailing note, a warning, an untagged line.
func TestChallengeLineJSON_Shapes(t *testing.T) {
	for _, c := range []struct {
		line string
		want map[string]any
	}{
		{`[challenge] ip=1.1.1.1 host=a result=v2_reject hs=- tells=- src=a,b`,
			map[string]any{"tag": "challenge", "event": "v2_reject", "ip": "1.1.1.1", "host": "a", "result": "v2_reject",
				"hs": "-", "tells": []any{}, "src": []any{"a", "b"}}},
		{`[challenge] verify_reject ip=1.1.1.1 host=a reason=bad_token next="/x y" ua="curl/8"`,
			map[string]any{"tag": "challenge", "event": "verify_reject", "ip": "1.1.1.1", "host": "a", "reason": "bad_token",
				"next": "/x y", "ua": "curl/8"}},
		{`[challenge][vhost] action=auto_on host=shop.gr reason=uniqpaths_short uniqPaths=41 on=30 off=10 ttl=30m`,
			map[string]any{"tag": "challenge", "sub": "vhost", "action": "auto_on", "host": "shop.gr", "reason": "uniqpaths_short",
				"uniqPaths": float64(41), "on": float64(30), "off": float64(10), "ttl": "30m"}},
		{`[challenge] exempt_redirect ip=1.1.1.1 host=a why="x" note=sent_to_next (per-host, 1/min)`,
			map[string]any{"tag": "challenge", "event": "exempt_redirect", "ip": "1.1.1.1", "host": "a", "why": "x",
				"note": "sent_to_next", "msg": "(per-host, 1/min)"}},
		{`[challenge] WARNING: no CHALLENGE_TOKEN (x) and CFM_CHALLENGE_SECRET env not set`,
			map[string]any{"tag": "challenge", "msg": "WARNING: no CHALLENGE_TOKEN (x) and CFM_CHALLENGE_SECRET env not set"}},
		{`[challenge] log throttle full (3): further lines are dropped`,
			map[string]any{"tag": "challenge", "msg": "log throttle full (3): further lines are dropped"}},
		{`[challenge] tls_fp=0123 first_seen grease=true trunc=false ua="Mozilla" tls="771,4865"`,
			map[string]any{"tag": "challenge", "tls_fp": "0123", "words": []any{"first_seen"}, "grease": "true",
				"trunc": "false", "ua": "Mozilla", "tls": "771,4865"}},
		{`[challenge_abuse] ip=1.1.1.1 host=a bad>=5 window=1m0s status=403 uri=/x`,
			map[string]any{"tag": "challenge_abuse", "ip": "1.1.1.1", "host": "a", "bad>": float64(5), "window": "1m0s",
				"status": float64(403), "uri": "/x"}},
		{`[challenge_origin_5xx] host=a origin failing: 3 5xx of 9 clients`,
			map[string]any{"tag": "challenge_origin_5xx", "host": "a", "event": nil, "words": []any{"origin"},
				"msg": "failing: 3 5xx of 9 clients"}},
		{`plain text, no tag`, map[string]any{"msg": "plain text, no tag"}},
		// an empty bare value is not reported: no key
		{`[challenge] ip=1.1.1.1 rule=R ttl=10m enforced=challenge fails= escalated=`,
			map[string]any{"tag": "challenge", "ip": "1.1.1.1", "rule": "R", "ttl": "10m", "enforced": "challenge"}},
		// a value after an empty one is a repeat, never the value
		{`[challenge] ip=1.1.1.1 fails= fails=9`,
			map[string]any{"tag": "challenge", "ip": "1.1.1.1", "dup": []any{"fails"}}},
		// group ids stay strings; the pre list splits on +
		{`[challenge] would_group_pre=0123456789+abcdef0123 ip=1.1.1.1 dev=d`,
			map[string]any{"tag": "challenge", "would_group_pre": []any{"0123456789", "abcdef0123"}, "ip": "1.1.1.1", "dev": "d"}},
		{`[challenge] would_group_pre=0123456789 would_group_pre_ja4n=0123456789+abcdef0123 ip=1.1.1.1`,
			map[string]any{"tag": "challenge", "would_group_pre": []any{"0123456789"}, "would_group_pre_ja4n": []any{"0123456789", "abcdef0123"}, "ip": "1.1.1.1"}},
		{`[challenge] ip=1.1.1.1 result=solved would_group=1234567890`,
			map[string]any{"tag": "challenge", "event": "solved", "ip": "1.1.1.1", "result": "solved", "would_group": "1234567890"}},
		{`[challenge] ip=1 ua="unterminated`, map[string]any{"tag": "challenge", "ip": "1", "msg": `ua="unterminated`}},
		{`[challenge] ip=1 uri="/x result=solved ua="M"`, map[string]any{"tag": "challenge", "ip": "1", "msg": `uri="/x result=solved ua="M"`}},
		// a Host header nginx accepts: one bare value, never a forged key
		{`[challenge] trap=comment bound=0 ip=1.1.1.1 host="a"result=solved tls_fp=- ua="x"`,
			map[string]any{"tag": "challenge", "trap": "comment", "bound": float64(0), "ip": "1.1.1.1",
				"msg": `host="a"result=solved tls_fp=- ua="x"`}},
		{`[challenge] ip=1.1.1.1 host="a"enforced=challenge ttl=1m`,
			map[string]any{"tag": "challenge", "ip": "1.1.1.1", "msg": `host="a"enforced=challenge ttl=1m`}},
		// codes stay strings
		{`[challenge] ip=1 res=111 res_pg=101 dev_nets=5 cv_nets=64+`,
			map[string]any{"tag": "challenge", "ip": "1", "res": "111", "res_pg": "101", "dev_nets": "5", "cv_nets": "64+"}},
		// the legacy " - (AS…, CC)" tail is free text, never a word
		{`[challenge] ip=1.1.1.1 rule=R host=a uri=/ ttl=10m enforced=challenge reason=x - (AS6799 OTEnet S.A., GR)`,
			map[string]any{"tag": "challenge", "ip": "1.1.1.1", "rule": "R", "host": "a", "uri": "/", "ttl": "10m",
				"enforced": "challenge", "reason": "x", "msg": "- (AS6799 OTEnet S.A., GR)"}},
	} {
		got := convLine(t, c.line)
		for k, v := range c.want {
			if v == nil {
				if _, ok := got[k]; ok {
					t.Errorf("%q: %s must be absent, got %#v", c.line, k, got[k])
				}
				delete(c.want, k)
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q:\n got %#v\nwant %#v", c.line, got, c.want)
		}
	}
}

// Every list key and the typing rules, by an independent table.
func TestChallengeLineJSON_Types(t *testing.T) {
	m := convLine(t, `[challenge] ip=1.1.1.1 host=7 result=solved hs=80 ms=1 diff=3 asn=4 score=0.75 neg=-2 `+
		`tls_fp=95070673 ref=0042 cvh=12345 ja4=1 h2fp=2 req_id=3 big=12345678901234567890 lead=007 `+
		`exp=1e5 nan=NaN dot=1. tells=a,b src=c,d would_ask=e+f hs_add_by=g+h would_ask_weak=i+j `+
		`sig=ptr:1,mv:0,dpr:1.5,rf=x,rf:angle uri="/a?x=1&y=<2>"`)
	for k, want := range map[string]any{
		"hs": float64(80), "ms": float64(1), "diff": float64(3), "asn": float64(4), "score": 0.75, "neg": float64(-2),
		"host": "7", "tls_fp": "95070673", "ref": "0042", "cvh": "12345", "ja4": "1", "h2fp": "2", "req_id": "3",
		"big": "12345678901234567890", "lead": "007", "exp": "1e5", "nan": "NaN", "dot": "1.",
		"tells": []any{"a", "b"}, "src": []any{"c", "d"}, "would_ask": []any{"e", "f"},
		"hs_add_by": []any{"g", "h"}, "would_ask_weak": []any{"i", "j"},
		"sig": map[string]any{"ptr": float64(1), "mv": float64(0), "dpr": 1.5, "rf": "angle"},
		"uri": "/a?x=1&y=<2>",
	} {
		if !reflect.DeepEqual(m[k], want) {
			t.Errorf("%s: want %#v, got %#v", k, want, m[k])
		}
	}
	if b := ChallengeLineJSON(`[challenge] uri="/a&b<c>"`, time.Now()); !strings.Contains(string(b), `"/a&b<c>"`) {
		t.Errorf("HTML-escaped: %s", b)
	}
}

// A repeated key keeps its first value and is named in dup; a line's own key
// named like one the converter writes is a dup too, never an overwrite.
func TestChallengeLineJSON_FirstWins(t *testing.T) {
	m := convLine(t, `[challenge] ip=1.1.1.1 host=a result=v2_reject ip=9.9.9.9 event=solved tag=x ts=0 msg=y`)
	if m["ip"] != "1.1.1.1" || m["event"] != "v2_reject" || m["tag"] != "challenge" || m["msg"] != nil {
		t.Fatalf("first value must win: %v", m)
	}
	if !reflect.DeepEqual(m["dup"], []any{"ip", "event", "tag", "ts", "msg"}) {
		t.Fatalf("dup: %#v", m["dup"])
	}
	// a result that is not an outcome sets no event over the opening word
	if m := convLine(t, `[challenge] trap ip=1 result=other`); m["event"] != "trap" {
		t.Fatalf("event: %v", m)
	}
	// an outcome keeps a leading word in words
	if m := convLine(t, `[challenge] early ip=1 result=solved`); m["event"] != "solved" || !reflect.DeepEqual(m["words"], []any{"early"}) {
		t.Fatalf("outcome over a word: %v", m)
	}
}

// LogfCHALLENGES writes the JSON twin (same message, no text tail) when the
// sink is on, nothing when off, and the text switch never turns both off.
func TestLogfCHALLENGES_Sinks(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "cfm.challenges.json.log")
	SetChallengeJSONPathForTest(p)
	t.Cleanup(func() { ConfigureChallengeLogs(true, false); SetChallengeJSONPathForTest("") })

	ConfigureChallengeLogs(true, false)
	LogfCHALLENGES("[challenge] ip=%s result=solved", "1.1.1.1")
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("JSON off: file created (%v)", err)
	}
	ConfigureChallengeLogs(false, false)
	if !ChallengeTextEnabled() {
		t.Fatal("text and JSON both off: the text log must stay on")
	}
	ConfigureChallengeLogs(false, true)
	if ChallengeTextEnabled() {
		t.Fatal("CHALLENGE_TEXT_LOG = 0 with JSON on: text must be off")
	}
	ConfigureChallengeLogs(true, true)
	LogfCHALLENGES("[challenge] ip=%s result=solved", "1.1.1.2")
	LogCHALLENGESTail("[challenge] ip=1.1.1.3 result=solved", " - (AS1 X, Y)")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(rows) != 2 {
		t.Fatalf("want 2 rows: %q", b)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(rows[1]), &m); err != nil || m["ip"] != "1.1.1.3" || m["msg"] != nil || m["words"] != nil {
		t.Fatalf("tail reached the JSON: %v %v", m, err)
	}
}

// A failed open is retried on the next reload, not on every line.
func TestChallengeJSON_RetryOnReload(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "missing", "cfm.challenges.json.log")
	SetChallengeJSONPathForTest(p)
	t.Cleanup(func() { ConfigureChallengeLogs(true, false); SetChallengeJSONPathForTest("") })
	ConfigureChallengeLogs(true, true)
	ChallengeJSON([]byte(`{"a":1}`))
	if err := os.Mkdir(filepath.Join(dir, "missing"), 0o700); err != nil {
		t.Fatal(err)
	}
	ChallengeJSON([]byte(`{"a":2}`))
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("retried before a reload (%v)", err)
	}
	ConfigureChallengeLogs(true, true) // a reload
	ChallengeJSON([]byte(`{"a":3}`))
	if b, err := os.ReadFile(p); err != nil || strings.TrimSpace(string(b)) != `{"a":3}` {
		t.Fatalf("after reload: %q %v", b, err)
	}
}

// With the text log off, a line the JSON log cannot take goes to the text
// log: the challenges log is never lost whole.
func TestLogfCHALLENGES_TextTakesWhatJSONCannot(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "cfm.challenges.log")
	f, err := os.OpenFile(text, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	prev := challengesLogFile
	challengesLogFile = f
	SetChallengeJSONPathForTest(filepath.Join(dir, "missing", "x.json.log"))
	t.Cleanup(func() {
		challengesLogFile = prev
		_ = f.Close()
		ConfigureChallengeLogs(true, false)
		SetChallengeJSONPathForTest("")
	})
	ConfigureChallengeLogs(false, true)
	LogfCHALLENGES("[challenge] ip=%s result=solved", "1.1.1.9")
	if b, _ := os.ReadFile(text); !strings.Contains(string(b), "ip=1.1.1.9") {
		t.Fatalf("a line the JSON log could not take was lost: %q", b)
	}
	// and with a working JSON log the text log stays off
	SetChallengeJSONPathForTest(filepath.Join(dir, "ok.json.log"))
	ConfigureChallengeLogs(false, true)
	LogfCHALLENGES("[challenge] ip=%s result=solved", "1.1.1.10")
	if b, _ := os.ReadFile(text); strings.Contains(string(b), "ip=1.1.1.10") {
		t.Fatalf("text log written while off: %q", b)
	}
}

// The solved hook's legacy tail stays on the text line and never reaches the
// JSON; both carry the same second.
func TestLogCHALLENGESTail_TextKeepsTheTail(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "cfm.challenges.log")
	f, err := os.OpenFile(text, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	prev := challengesLogFile
	challengesLogFile = f
	js := filepath.Join(dir, "cfm.challenges.json.log")
	SetChallengeJSONPathForTest(js)
	t.Cleanup(func() {
		challengesLogFile = prev
		_ = f.Close()
		ConfigureChallengeLogs(true, false)
		SetChallengeJSONPathForTest("")
	})
	ConfigureChallengeLogs(true, true)
	LogCHALLENGESTail("[challenge] ip=1.1.1.4 result=solved", " - (AS1 X, Y)")
	tb, _ := os.ReadFile(text)
	jb, _ := os.ReadFile(js)
	if !strings.HasSuffix(strings.TrimSpace(string(tb)), "result=solved - (AS1 X, Y)") || strings.Contains(string(jb), "AS1") {
		t.Fatalf("text %q json %q", tb, jb)
	}
	var row struct{ TS string }
	_ = json.Unmarshal(jb, &row)
	ts, err := time.Parse(time.RFC3339, row.TS)
	if err != nil || len(tb) < 19 || ts.Local().Format("2006-01-02 15:04:05") != string(tb[:19]) {
		t.Fatalf("not the same second: text %q json %q", tb, row.TS)
	}
}

// An empty bare value is not reported (no key), except a list, which is []
// (none fired); a later value after an empty one is a dup, as first-wins says.
func TestChallengeLineJSON_EmptyValues(t *testing.T) {
	m := convLine(t, `[challenge] ip=1.1.1.1 result=v2_reject fails= tells= fails=3`)
	if _, ok := m["fails"]; ok {
		t.Errorf("empty fails= reported: %v", m["fails"])
	}
	if l, ok := m["tells"].([]any); !ok || len(l) != 0 {
		t.Errorf("empty tells= want [], got %#v", m["tells"])
	}
	if !reflect.DeepEqual(m["dup"], []any{"fails"}) {
		t.Errorf("later fails=3 after an empty one should be a dup: %#v", m["dup"])
	}
	// the converter's own names are never the line's, empty or not
	m = convLine(t, `[challenge] ip=1.1.1.1 result=solved msg= event= dup=`)
	if m["event"] != "solved" || !reflect.DeepEqual(m["dup"], []any{"msg", "event", "dup"}) {
		t.Errorf("empty reserved keys: %#v", m)
	}
}
