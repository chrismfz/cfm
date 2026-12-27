package outbound

import (
	"net"
	"strings"
	"testing"
	"time"
)

func testVerdict(sig Signal) Verdict {
	return Verdict{
		When: time.Unix(1700000000, 0), UID: 2002, GID: 1000, Signal: sig,
		Count: 200, Threshold: 200, Window: time.Minute, UniqueDsts: 2, Severity: "warning",
		Dsts: []DstCount{
			{IP: net.IPv4(203, 0, 113, 10), Port: 443, Count: 180},
			{IP: net.ParseIP("2001:db8::1"), Port: 80, Count: 20},
		},
	}
}

func TestNotifyEventNamesTheCause(t *testing.T) {
	a := NewAlerter(newTestRuntime())
	v := testVerdict(SignalHTTP)
	lsphp := &procInfo{PID: 1234, Comm: "lsphp", CWD: "/home/site/shop", Cmdline: "lsphp:site/shop/index.php"}
	v.Procs = []procSample{{opener: lsphp}, {running: []procInfo{{PID: 9, Cmdline: "sleep 1"}}}, {opener: lsphp}}
	reqs := &siteRequests{total: 7, hosts: map[string]int{"shop.example": 7}, clients: map[string]int{"meta-externalagent": 6, "browsers": 1}, paths: map[string]int{"/a": 7}}
	c := newCause(v, reqs)
	c.networks = []string{"AS64500 Example", ""}

	ev := a.buildNotifyEvent(v, "siteuser", "sitegroup", c, EnrichInfo{}, EximSnap{})
	want := []string{
		"to 203.0.113.10:443 x180 (AS64500 Example)",
		"to [2001:db8::1]:80 x20",
		"opened by /home/site/shop/index.php (2 of 3 checks)",
		"visits to its sites meanwhile: 7 - shop.example x7; clients: meta-externalagent x6, browsers x1; pages: /a x7",
	}
	if got := strings.Join(ev.Samples, "\n"); got != strings.Join(want, "\n") {
		t.Fatalf("samples:\n%s", got)
	}
	if !strings.HasSuffix(ev.Reason, "outbound_dst=203.0.113.10:443 by=/home/site/shop/index.php") {
		t.Fatalf("reason: %q", ev.Reason)
	}
	for k, w := range map[string]string{
		"dst_ip": "203.0.113.10", "dst_port": "443", "dst_endpoint": "203.0.113.10:443",
		"destinations": "203.0.113.10:443*180,[2001:db8::1]:80*20", "pid": "1234", "proc": "lsphp",
		"opened_by": "/home/site/shop/index.php (2 of 3 checks)",
	} {
		if ev.Extra[k] != w {
			t.Errorf("extra %s = %q, want %q", k, ev.Extra[k], w)
		}
	}
	if ev.SrcIP != "" {
		t.Fatalf("outbound alerts should not overload SrcIP with destination IP, got %q", ev.SrcIP)
	}
}

// What merely ran as the user is not said to have opened the connections.
func TestNotifyEventRunningIsOnlyAHint(t *testing.T) {
	v := testVerdict(SignalHTTP)
	v.Procs = []procSample{{running: []procInfo{{PID: 9, Cmdline: "python3 x.py", CWD: "/home/site"}, {PID: 10, Cmdline: "lsphp"}}}}
	ev := NewAlerter(newTestRuntime()).buildNotifyEvent(v, "u", "g", newCause(v, nil), EnrichInfo{}, EximSnap{})
	got := strings.Join(ev.Samples, "\n")
	if !strings.Contains(got, "opener not seen; running as the user: python3 x.py in /home/site (1 of 1 checks)") || strings.Contains(got, "opened by") {
		t.Fatalf("samples:\n%s", got)
	}
	for _, k := range []string{"opened_by", "proc", "pid", "requests"} {
		if _, ok := ev.Extra[k]; ok {
			t.Errorf("%s reported without having been seen", k)
		}
	}
	if strings.Contains(ev.Reason, " by=") {
		t.Fatalf("reason: %q", ev.Reason)
	}
}
