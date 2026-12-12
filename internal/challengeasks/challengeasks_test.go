package challengeasks

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/logging"
)

func find(ks []Keyed, key string) (Count, bool) {
	for _, k := range ks {
		if k.Key == key {
			return k.Count, true
		}
	}
	return Count{}, false
}

// The asks by step and rule, the click pairing per (ip, host), settled vs
// unsettled, the C6 skips and the shadow members, from real line shapes
// (internal/logging ChallengeLineJSON).
func TestSummarize(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	old := now.Add(-30 * time.Minute).Format(time.RFC3339)
	recent := now.Add(-time.Minute).Format(time.RFC3339)
	lines := []string{
		// a group ask, clicked (a person on a farm's key)
		`{"ts":"` + old + `","tag":"challenge","event":"v2_confirm","ip":"198.51.100.1","host":"a.gr","confirm":"would_ask","ask_by":["group"],"would_ask":["group"],"would_ask_in":"ptr1","cc":"GR","asn_name":"OTE"}`,
		`{"ts":"` + old + `","tag":"challenge","event":"solved","ip":"198.51.100.1","host":"a.gr","v2_confirm":"clicked","cc":"GR","asn_name":"OTE"}`,
		// an ordinary + ua_stack ask, never clicked
		`{"ts":"` + old + `","tag":"challenge","event":"v2_confirm","ip":"203.0.113.9","host":"b.gr","confirm":"would_ask","ask_by":["ordinary","ua_stack"],"would_ask":["hw","ua_stack"],"ask_ctx":"farm","cc":"US","asn_name":"Level 3"}`,
		// an ask from before ask_by, unsettled (recent)
		`{"ts":"` + recent + `","tag":"challenge","event":"v2_confirm","ip":"203.0.113.10","host":"b.gr","confirm":"would_ask","would_ask":["hw"],"ask_ctx":"auto"}`,
		// a fallback ask and an under-attack ask (no confirm key)
		`{"ts":"` + old + `","tag":"challenge","event":"v2_confirm","ip":"203.0.113.11","host":"c.gr","confirm":"fallback"}`,
		`{"ts":"` + old + `","tag":"challenge","event":"v2_confirm","ip":"203.0.113.12","host":"c.gr"}`,
		// a click whose ask is not in the window
		`{"ts":"` + old + `","tag":"challenge","event":"solved","ip":"203.0.113.99","host":"d.gr","v2_confirm":"clicked"}`,
		// a C6 skip, and a shadow member on a pass
		`{"ts":"` + old + `","tag":"challenge","event":"solved","ip":"203.0.113.13","host":"e.gr","ask_skip":"clk","would_ask":["hw"]}`,
		`{"ts":"` + old + `","tag":"challenge","event":"solved","ip":"203.0.113.14","host":"f.gr","would_ask":"ua_stack","would_ask_in":"ptr1","cc":"US","tls_fp":"c28caa00"}`,
		`not json`,
		`{"ts":"` + old + `","tag":"challenge","sub":"vhost","action":"auto_on","host":"g.gr"}`,
	}
	s := Summarize(lines, now)
	if s.Lines != 11 || s.Parsed != 9 {
		t.Fatalf("lines %d parsed %d", s.Lines, s.Parsed)
	}
	if c, _ := find(s.ByConfirm, "would_ask"); c.Asked != 3 || c.Settled != 2 || c.SettledClicked != 1 || c.ClickPct != 50 {
		t.Fatalf("would_ask: %+v", c)
	}
	for _, k := range []string{"fallback", "attack"} {
		if c, ok := find(s.ByConfirm, k); !ok || c.Asked != 1 {
			t.Fatalf("%s: %+v", k, c)
		}
	}
	if c, _ := find(s.ByRule, "group"); c.Asked != 1 || c.SettledClicked != 1 || c.ClickPct != 100 {
		t.Fatalf("group: %+v", c)
	}
	if c, _ := find(s.ByRule, "ua_stack"); c.Asked != 1 || c.ClickPct != 0 {
		t.Fatalf("ua_stack: %+v", c)
	}
	if c, _ := find(s.ByRule, "(unknown)"); c.Asked != 1 || c.Settled != 0 || c.ClickPct != -1 {
		t.Fatalf("unknown: %+v", c)
	}
	if c, _ := find(s.ByMember, "hw"); c.Asked != 2 || c.Clients != 2 {
		t.Fatalf("hw: %+v", c)
	}
	if c, _ := find(s.ByInput, "ptr1"); c.Asked != 1 {
		t.Fatalf("ptr1: %+v", c)
	}
	if len(s.ClickersCC) != 1 || s.ClickersCC[0] != (KeyN{"GR", 1}) || s.ClickedUnpaired != 1 {
		t.Fatalf("clickers %v unpaired %d", s.ClickersCC, s.ClickedUnpaired)
	}
	if s.SkippedClk != 1 || s.SkippedClkHosts[0].Key != "e.gr" {
		t.Fatalf("skips %d %v", s.SkippedClk, s.SkippedClkHosts)
	}
	var ua *Shadow
	for i := range s.ShadowMembers {
		if s.ShadowMembers[i].Member == "ua_stack" {
			ua = &s.ShadowMembers[i]
		}
	}
	if ua == nil || ua.Lines != 1 || ua.ByIn[0].Key != "ptr1" || ua.TopFP[0].Key != "c28caa00" {
		t.Fatalf("ua_stack shadow: %+v", ua)
	}
	// a clicked solve is never a shadow line, nor counted twice
	for _, sh := range s.ShadowMembers {
		if sh.Member == "group" {
			t.Fatal("a click counted as a shadow pass")
		}
	}
}

// No JSON log: no file, no error.
func TestScanTailMissingLog(t *testing.T) {
	prev := LogPath
	LogPath = filepath.Join(t.TempDir(), "none.json.log")
	t.Cleanup(func() { LogPath = prev })
	f, n, err := ScanTail(context.Background(), 10, func(string) {})
	if f != "" || n != 0 || err != nil {
		t.Fatalf("%q %d %v", f, n, err)
	}
	p := filepath.Join(t.TempDir(), "c.json.log")
	if err := os.WriteFile(p, []byte("a\nb\nc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	LogPath = p
	var got []string
	if _, n, err := ScanTail(context.Background(), 2, func(s string) { got = append(got, s) }); err != nil || n != 2 || got[0] != "b" {
		t.Fatalf("%d %v %v", n, got, err)
	}
}

// Through the real converter (internal/logging ChallengeLineJSON): the
// writers' text lines; a re-post of an unclicked ask counted once; the
// same browser's later ask (a re-solve: ref is the browser's cookie
// reference, not one page) counted apart and its click paired to it; a
// replayed click apart.
func TestSummarizeWriterLines(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-20 * time.Minute)
	j := func(msg string) string { return string(logging.ChallengeLineJSON(msg, at)) }
	ask1 := `[challenge] ip=203.0.113.5 host=a.gr uri=/ result=v2_confirm hs=0 tells=- tls_fp=c28caa00 ua="Mozilla/5.0" cc=US asn=3356 asn_name="Level 3" scope=web confirm=would_ask ask_by=ordinary+ua_stack ask_clk=0/3 would_ask=hw+ua_stack would_ask_in=ptr1 ask_ctx=farm ref=AbCdEfGh`
	click := `[challenge] ip=203.0.113.5 host=a.gr uri=/ result=solved v2_confirm=clicked v2_confirm_ms=900 tls_fp=c28caa00 ua="Mozilla/5.0" cc=US asn=3356 asn_name="Level 3" scope=web ref=AbCdEfGh`
	lines := []string{
		j(ask1),
		j(ask1), // the same PoW re-posted without the token: asked again
		j(click),
		// a re-solve of the same browser minutes later, asked by the group
		j(`[challenge] ip=203.0.113.5 host=a.gr uri=/ result=v2_confirm hs=80 tells=linux_sw,sw_renderer tls_fp=c28caa00 ua="Mozilla/5.0" cc=US asn=3356 asn_name="Level 3" scope=web confirm=would_ask ask_by=group would_ask=group ref=AbCdEfGh`),
		j(click),
		j(click), // replayed
		// a C6 skip with a shadow member
		j(`[challenge] ip=198.51.100.7 host=b.gr uri=/ result=solved hs=0 tls_fp=- ua="Mozilla/5.0" cc=GR asn=6799 asn_name="OTEnet S.A." scope=web ask_skip=clk ask_clk=40/30 would_skip_clk=1 would_ask=tz_off ref=QqQqQqQq`),
		// a line that looks like an ask and does not decode
		`{"event":"v2_confirm","would_ask":[1]}`,
	}
	s := Summarize(lines, now)
	if c, _ := find(s.ByConfirm, "would_ask"); c.Asked != 2 || c.SettledClicked != 2 {
		t.Fatalf("would_ask: %+v", c)
	}
	if s.Reasked != 1 || s.ClickedRepeat != 1 || s.ClickedUnpaired != 0 || s.Undecoded != 1 {
		t.Fatalf("reasked %d repeat %d unpaired %d undecoded %d", s.Reasked, s.ClickedRepeat, s.ClickedUnpaired, s.Undecoded)
	}
	for _, r := range []string{"ua_stack", "group"} {
		if c, _ := find(s.ByRule, r); c.SettledClicked != 1 {
			t.Fatalf("%s: %+v", r, c)
		}
	}
	if c, _ := find(s.ByInput, "ptr1"); c.Asked != 1 {
		t.Fatalf("ptr1: %+v", c)
	}
	if s.SkippedClk != 1 || len(s.ShadowMembers) != 1 || s.ShadowMembers[0].Member != "tz_off" || s.ShadowMembers[0].ByCC[0].Key != "GR" {
		t.Fatalf("skip %d shadow %+v", s.SkippedClk, s.ShadowMembers)
	}
}

// A re-ask moves the ask's settle time; a click never pairs with another
// browser's ask behind the same address; nothing decoded is flagged.
func TestSummarizeSettleAndNAT(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	ts := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	lines := []string{
		`{"ts":"` + ts(8*time.Minute) + `","event":"v2_confirm","ip":"198.51.100.1","host":"a.gr","confirm":"would_ask","ref":"R1"}`,
		`{"ts":"` + ts(3*time.Minute) + `","event":"v2_confirm","ip":"198.51.100.1","host":"a.gr","confirm":"would_ask","ref":"R1"}`,
		// another browser behind the same address clicks; its own ask
		// fell before the window
		`{"ts":"` + ts(2*time.Minute) + `","event":"solved","ip":"198.51.100.1","host":"a.gr","v2_confirm":"clicked","ref":"R2"}`,
	}
	s := Summarize(lines, now)
	if c, _ := find(s.ByConfirm, "would_ask"); c.Asked != 1 || c.Settled != 0 {
		t.Fatalf("settled on the first line: %+v", c)
	}
	if s.ClickedUnpaired != 1 {
		t.Fatalf("another browser's click paired: unpaired %d", s.ClickedUnpaired)
	}
	if w := Summarize([]string{`{"event":"solved","would_ask":[2]}`}, now); w.Warning == "" {
		t.Fatal("no warning with nothing decoded")
	}
}

// A browser that keeps coming back unclicked is a new ask every
// confirmSettle from the first line, not one ask forever.
func TestSummarizeReaskBounded(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var lines []string
	for i := 50; i >= 0; i -= 5 {
		lines = append(lines, `{"ts":"`+now.Add(-time.Duration(i)*time.Minute).Format(time.RFC3339)+`","event":"v2_confirm","ip":"203.0.113.1","host":"a.gr","confirm":"would_ask","ref":"R"}`)
	}
	s := Summarize(lines, now)
	if c, _ := find(s.ByConfirm, "would_ask"); c.Asked < 5 {
		t.Fatalf("an unclicked browser chained into %d asks (reasked %d)", c.Asked, s.Reasked)
	}
}
