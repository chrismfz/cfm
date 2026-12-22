package takeover

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/detectors/ftpd"
	"cfm/internal/detectors/ssh"
	"cfm/internal/logins"
)

// TestReplayDir replays a node's logs through the engine, the way the
// daemon would have judged them (docs/account-takeover.md "Replaying a
// node's logs"). Skipped unless CFM_TAKEOVER_REPLAY names a directory
// holding:
//
//	access_log      cPanel's access_log (or a filtered copy of it)
//	session_log     its session_log (NEW lines are enough)
//	body_facts.log  cfm-edge's body facts (optional)
//	geo.txt         "<ip> <CC or -> <ASN>" per client address
//	userdomains     /etc/userdomains (optional: mailbox domain → account)
//	logins          sshd's and the FTP daemon's lines from secure, auth.log
//	                or messages (optional; other lines are skipped)
//
// Every file is optional but geo.txt.
//
// CFM_TAKEOVER_JUDGE_FROM (RFC3339) is when judging starts: what came
// before only builds the history, as the first run does on a node.
func TestReplayDir(t *testing.T) {
	dir := os.Getenv("CFM_TAKEOVER_REPLAY")
	if dir == "" {
		t.Skip("CFM_TAKEOVER_REPLAY not set")
	}
	from, err := time.Parse(time.RFC3339, os.Getenv("CFM_TAKEOVER_JUDGE_FROM"))
	if err != nil {
		t.Fatalf("CFM_TAKEOVER_JUDGE_FROM: %v", err)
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
		at    time.Time
		pri   int
		line  string
		login logins.Event
	}
	var evs []ev
	readLines(t, filepath.Join(dir, "session_log"), func(l string) {
		if s, ok := parseSessionNew(l); ok {
			evs = append(evs, ev{at: s.At, pri: 0, line: l})
		}
	})
	readLines(t, filepath.Join(dir, "body_facts.log"), func(l string) {
		if u, ok := parseBodyFacts(l); ok {
			evs = append(evs, ev{at: u.At, pri: 1, line: l})
		}
	})
	readLines(t, filepath.Join(dir, "access_log"), func(l string) {
		if r, ok := parseAccess(l); ok {
			evs = append(evs, ev{at: r.At, pri: 2, line: l})
		}
	})
	readLines(t, filepath.Join(dir, "logins"), func(l string) {
		now := from.AddDate(0, 2, 0) // a syslog line has no year
		x, ok := ssh.ParseAccepted(l, now)
		if !ok {
			x, ok = ftpd.ParseSuccess(l, now)
		}
		if ok && !x.At.Equal(now) {
			evs = append(evs, ev{at: x.At, pri: 3, login: x})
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

	num := func(key string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(key)); err == nil {
			return n
		}
		return def
	}
	cfg := Config{SkipRootTransfer: true, ASNMinDays: 14, MinHistoryDays: num("CFM_TAKEOVER_MIN_DAYS", 3),
		LearnDays: num("CFM_TAKEOVER_LEARN_DAYS", 14), SSH: true, FTP: true, Mail: true}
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
	judged, novel := map[string]map[string]bool{}, map[string]string{}
	for _, x := range evs {
		switch x.pri {
		case 0:
			e.OnSessionLine(x.line)
		case 1:
			e.OnBodyLine(x.line)
		case 2:
			e.OnAccessLine(x.line)
		default:
			e.OnLogins([]logins.Event{x.login})
		}
		if x.at.Sub(last) >= 10*time.Second {
			e.Tick(x.at)
			last = x.at
		}
		for _, s := range e.sessions {
			if !s.Start.Before(from) && s.exempt == "" {
				if judged[s.Service] == nil {
					judged[s.Service] = map[string]bool{}
				}
				k := s.Token + "|" + s.User + "|" + s.Key + "|" + s.Cred + "|" + s.Start.Format("0102")
				judged[s.Service][k] = true
				if s.Novelty != "" {
					novel[s.Service+" "+k] = fmt.Sprintf("%s %s %s %s", s.Novelty, s.CC, s.Start.Format(time.RFC3339), s.Origin)
				}
			}
		}
	}
	e.Tick(last.Add(2 * time.Hour))
	t.Logf("replayed %d lines; judged from %s: %d cPanel, %d ssh, %d FTP sessions, %d of them novel; %d findings", len(evs),
		from.Format(time.RFC3339), len(judged[svcCPanel]), len(judged[logins.SSH]), len(judged[logins.FTP]), len(novel), len(got))
	for k, v := range novel {
		t.Logf("NOVEL %s: %s", k, v)
	}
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
