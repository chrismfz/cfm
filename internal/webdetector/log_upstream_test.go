package webdetector

import (
	"fmt"
	"testing"
	"time"
)

// The upstream columns (LogRec.Upstream, LogRec.UpstreamName) are read by the
// 403 counters' skips (wp_rest_403.go, rule_block_403.go), the traffic mix,
// the auth corpus and Signal P.

func TestParseTSV_Upstream(t *testing.T) {
	line := func(urt string) string {
		return "1791466170.6\t172.81.132.89\tvilladimitramykonos.com\tPOST\t/wp-admin/admin-ajax.php\tHTTP/1.1\t403\t7007\t0.065\t" + urt + "\t-\tMozilla/5.0"
	}
	cases := []struct {
		urt  string
		want bool
	}{
		{"0.064", true},
		{"0.000", true},    // a fast origin still answered
		{"0.1, 0.2", true}, // a retried upstream (URT parses as 0)
		{"-", false},       // answered at the edge
		{"", false},
	}
	for _, c := range cases {
		rec, ok := parseTSV(line(c.urt))
		if !ok {
			t.Fatalf("urt %q: line did not parse", c.urt)
		}
		if rec.Upstream != c.want {
			t.Errorf("urt %q: Upstream = %v, want %v", c.urt, rec.Upstream, c.want)
		}
	}
}

// TestParseTSV_UpstreamName: only the edge's socket line carries the 13th
// column (the upstream name); a 12-column socket line (an edge on the older
// module) leaves it empty. A file TSV never has one: past column 11 is the UA
// (escape=none logs raw TABs), whatever it looks like.
func TestParseTSV_UpstreamName(t *testing.T) {
	base := "1791466170.6\t172.81.132.89\ta.gr\tPOST\t/xmlrpc.php\tHTTP/1.1\t403\t7\t0.002\t0.001\t-\tMozilla/5.0"
	rec, ok := parseSocketTSV(base + "\tcfm_challenge")
	if !ok || rec.UpstreamName != "cfm_challenge" || rec.UA != "mozilla/5.0" {
		t.Errorf("socket, 13 columns: ok=%v name=%q ua=%q", ok, rec.UpstreamName, rec.UA)
	}
	rec, ok = parseSocketTSV(base)
	if !ok || rec.UpstreamName != "" || rec.UA != "mozilla/5.0" {
		t.Errorf("socket, 12 columns: ok=%v name=%q ua=%q", ok, rec.UpstreamName, rec.UA)
	}
	for _, tail := range []string{"-", "cfm_apache", "sqlmap/1.7 (https://sqlmap.org)"} {
		rec, ok = parseTSV(base + "\t" + tail)
		if !ok || rec.UpstreamName != "" || rec.UA != "mozilla/5.0\t"+tail {
			t.Errorf("file TSV with a TAB in the UA (%q): ok=%v name=%q ua=%q", tail, ok, rec.UpstreamName, rec.UA)
		}
	}
}

// TestShouldLogVhostSuppressSweeps: per-(host, ip) keys from a rotating swarm
// do not accumulate; expired ones are dropped once the map is large.
func TestShouldLogVhostSuppressSweeps(t *testing.T) {
	e := &Engine{}
	t0 := time.Unix(1791466170, 0)
	for i := 0; i < vhostSuppressSweepAt+10; i++ {
		e.shouldLogVhostSuppress(fmt.Sprintf("abuseshadow:test:a.gr|10.0.%d.%d", i/256, i%256), t0)
	}
	if !e.shouldLogVhostSuppress("abuseshadow:test:a.gr|192.0.2.1", t0.Add(time.Hour)) {
		t.Fatal("a new key must log")
	}
	if n := len(e.vhostSuppressLoggedAt); n != 1 {
		t.Errorf("expired keys must be swept, %d left", n)
	}
	if e.shouldLogVhostSuppress("abuseshadow:test:a.gr|192.0.2.1", t0.Add(time.Hour+time.Minute)) {
		t.Error("the throttle itself must still hold inside the window")
	}
}
