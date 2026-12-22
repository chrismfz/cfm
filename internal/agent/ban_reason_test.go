package agent

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/alerts"
	"cfm/internal/locate"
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

func ban(ip, kind, section, mode string, at time.Time, ttl time.Duration) alerts.Record {
	return alerts.Record{TsUnix: at.Unix(), IP: ip, Kind: kind, Section: section, TTLSec: int64(ttl.Seconds()), Extra: map[string]string{"block_mode": mode}}
}

func nftBlock(set string) locate.Location {
	return locate.Location{Source: "nft", List: set, Action: locate.ActionBlock}
}

// The reason of the node's own ban comes from the alert log: the newest one
// still in force, never a dry run or one that ran out.
func TestNameOwnBans_Reason(t *testing.T) {
	now := time.Now()
	s := banLog(t,
		// orion, 2026-12-22: three web_agent_flood bans, the last in force.
		ban("198.51.100.1", "SSH/AUTHFAIL", "ssh_auth", "ttl", now.Add(-2*time.Hour), 15*time.Minute),
		ban("198.51.100.1", "WEB/BOT", "webdetector", "ttl", now.Add(-5*time.Minute), 15*time.Minute),
		ban("198.51.100.1", "WAF/SQLI", "waf_security", "dryrun", now.Add(-time.Minute), 0),
		ban("198.51.100.2", "WEB/404", "webdetector", "ttl", now.Add(-time.Hour), 15*time.Minute),
		ban("198.51.100.3", "portscan", "", "permanent", now.Add(-48*time.Hour), 0),
		ban("2001:db8::1", "FTP/AUTHFAIL", "ftpd", "ttl", now.Add(-time.Minute), time.Hour),
	)
	for _, tc := range []struct{ ip, set, want string }{
		{"198.51.100.1", "block_v4", "WEB/BOT | webdetector"},
		{" 198.51.100.1 ", "block_v4", "WEB/BOT | webdetector"},
		{"198.51.100.2", "block_v4", ""}, // ran out: not this ban's reason
		{"198.51.100.3", "block_v4", "portscan"},
		{"198.51.100.4", "block_v4", ""},
		{"2001:db8:0::1", "block_v6_clients", "FTP/AUTHFAIL | ftpd"},
	} {
		locs := []locate.Location{nftBlock(tc.set)}
		if !nameOwnBans(context.Background(), s, tc.ip, locs, now) || locs[0].Reason != tc.want {
			t.Errorf("%s: reason %q, want %q", tc.ip, locs[0].Reason, tc.want)
		}
	}
}

// Only this node's own ban sets, and never over a reason a source gave.
func TestNameOwnBans_LeavesOtherFindings(t *testing.T) {
	now := time.Now()
	s := banLog(t, ban("198.51.100.1", "WEB/BOT", "webdetector", "ttl", now.Add(-time.Minute), time.Hour))
	locs := []locate.Location{
		nftBlock("block_ext_v4_hosts_myblock"),
		{Source: "nft", List: "allow_v4", Action: locate.ActionAllow},
		{Source: "cfm.deny", List: "cfm.deny", Action: locate.ActionBlock, Reason: "manual"},
		{Source: "imunify360", List: "drop", Action: locate.ActionBlock},
		nftBlock("block_v4"),
	}
	nameOwnBans(context.Background(), s, "198.51.100.1", locs, now)
	for i, want := range []string{"", "", "manual", "", "WEB/BOT | webdetector"} {
		if locs[i].Reason != want {
			t.Errorf("%s %s: reason %q, want %q", locs[i].Source, locs[i].List, locs[i].Reason, want)
		}
	}
}

// No alert log is not an error; an unreadable one says so, and the finding
// still goes out.
func TestNameOwnBans_WithoutALog(t *testing.T) {
	locs := []locate.Location{nftBlock("block_v4")}
	if !nameOwnBans(context.Background(), nil, "198.51.100.1", locs, time.Now()) {
		t.Error("no store read as a failure")
	}
	s := banLog(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if nameOwnBans(ctx, s, "198.51.100.1", locs, time.Now()) || locs[0].Reason != "" {
		t.Error("a failed read was not reported")
	}
}
