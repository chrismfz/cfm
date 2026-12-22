package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/alerts"
	"cfm/internal/locate"
	"cfm/internal/unblock"
)

func banLog(t *testing.T, rows ...alerts.Record) *alerts.Store {
	t.Helper()
	s, err := alerts.Open(filepath.Join(t.TempDir(), "alerts.db"), alerts.DefaultMaxAge, alerts.DefaultMaxRows)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	for _, r := range rows {
		s.Add(r)
	}
	s.Flush()
	return s
}

func ban(ip, kind, section, mode string, at time.Time, ttl time.Duration, extra ...string) alerts.Record {
	r := alerts.Record{TsUnix: at.Unix(), IP: ip, Kind: kind, Section: section, TTLSec: int64(ttl.Seconds()), Extra: map[string]string{"block_mode": mode}}
	for i := 0; i+1 < len(extra); i += 2 {
		r.Extra[extra[i]] = extra[i+1]
	}
	return r
}

func nftBlock(set string) locate.Location {
	return locate.Location{Source: "nft", List: set, Action: locate.ActionBlock}
}

// live answers banReasons.left from "set elem" => time left.
func live(m map[string]time.Duration) func(string, string) (time.Duration, bool, error) {
	return func(set, elem string) (time.Duration, bool, error) {
		d, ok := m[set+" "+elem]
		return d, ok, nil
	}
}

// The reason is the recorded ban the live element is, and no other.
func TestBanReasons_MatchTheLiveBan(t *testing.T) {
	now := time.Now()
	const day = 24 * time.Hour
	s := banLog(t,
		// orion, 2026-12-22: web_agent_flood, 15 minutes, after an older ban.
		ban("198.51.100.1", "SSH/AUTHFAIL", "ssh_auth", "ttl", now.Add(-2*time.Hour), 15*time.Minute),
		ban("198.51.100.1", "WEB/BOT", "webdetector", "ttl", now.Add(-5*time.Minute), 15*time.Minute),
		ban("198.51.100.1", "WAF/SQLI", "waf_security", "dryrun", now.Add(-time.Minute), 0),
		// A 7d ban stands; the 15m one after it changed nothing.
		ban("198.51.100.2", "WAF/SQLI", "waf_security", "ttl", now.Add(-day), 7*day),
		ban("198.51.100.2", "WEB/BOT", "webdetector", "ttl", now.Add(-time.Minute), 15*time.Minute, "block_kept", "longer"),
		// Permanent, unblocked since, then banned by hand for a day.
		ban("198.51.100.3", "SSH/AUTHFAIL", "ssh_auth", "permanent", now.Add(-20*day), 0),
		ban("198.51.100.4", "portscan", "", "permanent", now.Add(-2*day), 0),
		// An IPv6 client is banned as its /64, by whichever address it used.
		ban("2001:db8:1:2::1", "FTP/AUTHFAIL", "ftpd", "ttl", now.Add(-time.Minute), time.Hour, "block_net", "2001:db8:1:2::/64"),
		ban("2001:db8:9:9::1", "WEB/404", "webdetector", "ttl", now.Add(-time.Minute), time.Hour),
	)
	b := banReasons{store: s, left: live(map[string]time.Duration{
		"block_v4 198.51.100.1":              10 * time.Minute,
		"block_v4 198.51.100.2":              6 * day,
		"block_v4 198.51.100.3":              day,
		"block_v4 198.51.100.4":              0,
		"block_v6_clients 2001:db8:1:2::/64": 59 * time.Minute,
		"block_v6 2001:db8:1:2::1":           59 * time.Minute,
		"block_v6 2001:db8:9:9::1":           59 * time.Minute,
	})}
	for _, tc := range []struct{ ip, set, want string }{
		{"198.51.100.1", "block_v4", "WEB/BOT | webdetector"},
		{" 198.51.100.1 ", "block_v4", "WEB/BOT | webdetector"},
		{"198.51.100.2", "block_v4", "WAF/SQLI | waf_security"},
		{"198.51.100.3", "block_v4", ""},
		{"198.51.100.4", "block_v4", "portscan"},
		{"198.51.100.5", "block_v4", ""},
		{"2001:db8:1:2::1", "block_v6_clients", "FTP/AUTHFAIL | ftpd"},
		{"2001:db8:1:2:aaaa::7", "block_v6_clients", "FTP/AUTHFAIL | ftpd"},
		{"2001:db8:1:3::1", "block_v6_clients", ""},
		{"2001:db8:1:2::1", "block_v6", ""}, // the row's ban was the /64
		{"2001:db8:9:9::1", "block_v6", "WEB/404 | webdetector"},
	} {
		locs := []locate.Location{nftBlock(tc.set)}
		if err := b.name(context.Background(), tc.ip, locs, now); err != nil || locs[0].Reason != tc.want {
			t.Errorf("%s in %s: reason %q (%v), want %q", tc.ip, tc.set, locs[0].Reason, err, tc.want)
		}
	}
}

// Only this node's own ban sets, never over a reason a source gave, and not
// when cfm.deny holds the address: that line has the reason.
func TestBanReasons_LeaveOtherFindings(t *testing.T) {
	now := time.Now()
	b := banReasons{
		store: banLog(t, ban("198.51.100.1", "WEB/BOT", "webdetector", "permanent", now.Add(-time.Minute), 0)),
		left:  live(map[string]time.Duration{"block_v4 198.51.100.1": 0}),
	}
	locs := []locate.Location{
		nftBlock("block_ext_v4_hosts_myblock"),
		{Source: "nft", List: "allow_v4", Action: locate.ActionAllow},
		{Source: "imunify360", List: "drop", Action: locate.ActionBlock},
		nftBlock("block_v4"),
	}
	if err := b.name(context.Background(), "198.51.100.1", locs, now); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"", "", "", "WEB/BOT | webdetector"} {
		if locs[i].Reason != want {
			t.Errorf("%s %s: reason %q, want %q", locs[i].Source, locs[i].List, locs[i].Reason, want)
		}
	}
	locs = []locate.Location{nftBlock("block_v4"), {Source: "cfm.deny", List: "cfm.deny", Action: locate.ActionBlock, Reason: "manual"}}
	if err := b.name(context.Background(), "198.51.100.1", locs, now); err != nil || locs[0].Reason != "" {
		t.Errorf("reason %q (%v) next to cfm.deny's", locs[0].Reason, err)
	}
}

// A failure stops the batch, keeps what was named, and loses no finding.
func TestBanReasons_BatchStopsAtAFailure(t *testing.T) {
	now := time.Now()
	calls := 0
	b := banReasons{
		store: banLog(t,
			ban("198.51.100.1", "WEB/BOT", "webdetector", "permanent", now, 0),
			ban("198.51.100.2", "WEB/BOT", "webdetector", "permanent", now, 0),
			ban("198.51.100.3", "WEB/BOT", "webdetector", "permanent", now, 0)),
		left: func(string, string) (time.Duration, bool, error) {
			if calls++; calls > 1 {
				return 0, false, errors.New("netlink")
			}
			return 0, true, nil
		},
	}
	reqs := []PendingUnblock{{ID: 1, IP: "198.51.100.1"}, {ID: 9, IP: "bad"}, {ID: 2, IP: "198.51.100.2"}, {ID: 3, IP: "198.51.100.3"}}
	found := map[int]*locate.Result{}
	for _, id := range []int{1, 2, 3} {
		found[id] = &locate.Result{Locations: []locate.Location{nftBlock("block_v4")}}
	}
	b.nameBans(context.Background(), reqs, found)
	if calls != 2 || found[1].Locations[0].Reason != "WEB/BOT | webdetector" || found[2].Locations[0].Reason != "" || len(found[3].Locations) != 1 {
		t.Errorf("calls=%d found=%+v %+v %+v", calls, found[1], found[2], found[3])
	}
	banReasons{}.nameBans(context.Background(), reqs, found) // no alert log
}

// The confirm is success=true whatever happened, so it says when the search
// has a gap: cfm-web must not read "found nothing" as "not blocked".
func TestConfirmUnblock_SaysWhenTheSearchIsIncomplete(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = nil
		_ = json.NewDecoder(r.Body).Decode(&body)
	}))
	defer srv.Close()
	c := &APIClient{BaseURL: srv.URL, Token: "t", HTTP: srv.Client()}
	waf := &unblock.Result{WAF: &unblock.WAFResult{Cleared: []unblock.WAFFinding{{Plane: "geo"}}}}
	for _, tc := range []struct {
		name  string
		found *locate.Result
		res   *unblock.Result
		want  any
	}{
		{"complete", &locate.Result{Skipped: map[string]string{"imunify360": "not installed", "fail2ban": "service not active"}}, nil, nil},
		{"nft unread", &locate.Result{Skipped: map[string]string{"nft": "timeout", "fail2ban": "not installed"}}, nil, "nft: timeout"},
		{"never ran", nil, nil, "search: did not run"},
		{"never ran, waf cleared", nil, waf, "search: did not run"},
	} {
		c.confirmUnblock(1, "198.51.100.1", tc.found, tc.res)
		if body["incomplete"] != tc.want || body["success"] != true {
			t.Errorf("%s: body %v, want incomplete %v", tc.name, body, tc.want)
		}
	}
}
