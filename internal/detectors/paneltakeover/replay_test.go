package paneltakeover

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestReplayDir replays a node's logs through the engine, the way the
// daemon would have judged them (docs/panel-takeover.md "Replaying a
// node's logs"). Skipped unless CFM_PANEL_TAKEOVER_REPLAY names a directory
// holding:
//
//	access_log      cPanel's access_log (or a filtered copy of it)
//	session_log     its session_log (NEW lines are enough)
//	body_facts.log  cfm-edge's body facts (optional)
//	geo.txt         "<ip> <CC or -> <ASN>" per client address
//	userdomains     /etc/userdomains (optional: mailbox domain → account)
//
// CFM_PANEL_TAKEOVER_JUDGE_FROM (RFC3339) is when judging starts: what came
// before only builds the history, as the first run does on a node.
func TestReplayDir(t *testing.T) {
	dir := os.Getenv("CFM_PANEL_TAKEOVER_REPLAY")
	if dir == "" {
		t.Skip("CFM_PANEL_TAKEOVER_REPLAY not set")
	}
	from, err := time.Parse(time.RFC3339, os.Getenv("CFM_PANEL_TAKEOVER_JUDGE_FROM"))
	if err != nil {
		t.Fatalf("CFM_PANEL_TAKEOVER_JUDGE_FROM: %v", err)
	}
	geo := map[string]struct {
		cc  string
		asn uint
	}{}
	readLines(t, filepath.Join(dir, "geo.txt"), func(l string) {
		f := strings.Fields(l)
		if len(f) != 3 {
			return
		}
		n, _ := strconv.Atoi(f[2])
		cc := f[1]
		if cc == "-" {
			cc = ""
		}
		geo[f[0]] = struct {
			cc  string
			asn uint
		}{cc, uint(n)}
	})
	owners := map[string]string{}
	readLines(t, filepath.Join(dir, "userdomains"), func(l string) {
		if d, u, ok := strings.Cut(l, ":"); ok {
			owners[strings.TrimSpace(d)] = strings.TrimSpace(u)
		}
	})

	type ev struct {
		at   time.Time
		pri  int
		line string
	}
	var evs []ev
	readLines(t, filepath.Join(dir, "session_log"), func(l string) {
		if s, ok := parseSessionNew(l); ok {
			evs = append(evs, ev{s.At, 0, l})
		}
	})
	readLines(t, filepath.Join(dir, "body_facts.log"), func(l string) {
		if u, ok := parseBodyFacts(l); ok {
			evs = append(evs, ev{u.At, 1, l})
		}
	})
	readLines(t, filepath.Join(dir, "access_log"), func(l string) {
		if r, ok := parseAccess(l); ok {
			evs = append(evs, ev{r.At, 2, l})
		}
	})
	sort.SliceStable(evs, func(i, j int) bool {
		if !evs[i].at.Equal(evs[j].at) {
			return evs[i].at.Before(evs[j].at)
		}
		return evs[i].pri < evs[j].pri
	})
	if len(evs) == 0 {
		t.Fatal("nothing to replay")
	}

	minDays, _ := strconv.Atoi(os.Getenv("CFM_PANEL_TAKEOVER_MIN_DAYS"))
	cfg := Config{SkipRootTransfer: true, ASNMinDays: 14, MinHistoryDays: minDays}
	e := newEngine(cfg, newHistory(evs[0].at), from)
	e.geo = func(ip string) (string, uint) { g := geo[ip]; return g.cc, g.asn }
	e.gateway = defaultGateway
	e.ownersOf = func(d []string) map[string]string {
		out := map[string]string{}
		for _, x := range d {
			out[x] = owners[x]
		}
		return out
	}
	var got []Finding
	e.publish = func(f Finding) bool { got = append(got, f); return true }
	var last time.Time
	judged := map[string]bool{}
	for _, x := range evs {
		switch x.pri {
		case 0:
			e.OnSessionLine(x.line)
		case 1:
			e.OnBodyLine(x.line)
		default:
			e.OnAccessLine(x.line)
		}
		if x.at.Sub(last) >= 10*time.Second {
			e.Tick(x.at)
			last = x.at
		}
		for _, s := range e.sessions {
			if s.judgeable && !s.Mailbox {
				judged[s.Token+"|"+s.Account] = true
			}
		}
	}
	e.Tick(last.Add(2 * time.Hour))
	t.Logf("replayed %d lines, %d cPanel sessions judged from %s, %d findings", len(evs), len(judged), from.Format(time.RFC3339), len(got))
	for _, f := range got {
		t.Logf("FINDING %s %s\n  samples: %s", f.Severity, f.Message, strings.Join(f.Samples, " | "))
	}
}

func readLines(t *testing.T, path string, fn func(string)) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		fn(sc.Text())
	}
}
