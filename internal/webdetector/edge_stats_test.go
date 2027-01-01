package webdetector

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/edgenative"
)

func esLive(since, accepted, native, lua int64) edgenative.Live {
	var l edgenative.Live
	l.Since = since
	l.Conn.Active, l.Conn.Accepted = 12, accepted
	l.TLS.Idle, l.TLS.Counted = accepted/2, true
	l.Conn.Requests = accepted * 2
	l.Workers = []edgenative.LiveWorker{{PID: 7, Conn: 90, ConnMax: 100, LateMs: 3}, {PID: 8, Conn: 5, ConnMax: 100, LateMs: 9}}
	l.Flow = edgenative.LiveFlow{"passed": float64(native), "left": float64(lua), "left_body": float64(lua)}
	return l
}

func TestEdgeStatsLine(t *testing.T) {
	now := time.Now()
	ts := float64(now.UnixMilli()) / 1000
	was := make([]int64, esLines)
	for i := range esCounts {
		was[i] = esCounts[i].Load()
	}
	for _, r := range []LogRec{
		{TS: ts, Status: 200, URI: "/", UpstreamName: "cfm_apache", Upstream: true, URT: 0.25},
		{TS: ts, Status: 502, URI: "/", UpstreamName: "cfm_apache", Upstream: true, URT: 0.05},
		{TS: ts, Status: 200, URI: "/a.css", UpstreamName: "cfm_apache"},
		{TS: ts, Status: 403, URI: "/x", UpstreamName: "cfm_block"},
		{TS: ts, Status: 404, URI: "/y", UpstreamName: "cfm_apache", Upstream: true},
		{TS: ts, Status: 303, URI: "/", UpstreamName: "cfm_challenge", Upstream: true},
		{TS: ts, Status: 200, URI: "/__cfm_challenge?x", UpstreamName: "cfm_own", Method: "GET"},
		{TS: ts, Status: 303, URI: "/__cfm_verify", UpstreamName: "cfm_own", Method: "POST"},
		{TS: ts, Status: 403, URI: "/__cfm_verify", UpstreamName: "cfm_own", Method: "POST"},
		{TS: ts - 300, Status: 200, URI: "/", UpstreamName: "cfm_apache", Upstream: true}, // kept while the daemon was away
		{Status: 200, URI: "/", UpstreamName: "cfm_redirect"}, // a line without a time is now
	} {
		at := tsToTime(r.TS)
		if r.TS == 0 {
			at = now
		}
		edgeStatsLine(&r, at)
	}
	want := map[int]int64{
		esReq: 10, es2xx: 4, es3xx: 2, es403: 2, es4xx: 1, es5xx: 1, es429: 0, esOrigin: 3, esOriginMs: 300, esCached: 1, esBlocked: 1,
		esChallenge: 4, esChallengePage: 1, esVerifyPass: 1, esVerifyFail: 1,
	}
	if len(want) != esLines {
		t.Fatalf("%d of %d counts are checked", len(want), esLines)
	}
	for i, n := range want {
		if got := esCounts[i].Load() - was[i]; got != n {
			t.Errorf("count %d = %d, want %d", i, got, n)
		}
	}
}

// The counts of two samples' difference; none over a restart of the edge, or where it did not answer.
func TestEdgeStatsSample(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := newESSampler(now)
	answers := []any{esLive(5, 100, 10, 30), esLive(5, 160, 40, 40), esLive(9, 3, 1, 1), errors.New("gone"), esLive(9, 50, 9, 9), esLive(9, 60, 19, 9)}
	tick := int64(0)
	s.ticks = func(pid int) (int64, bool) { tick += 50; return tick, pid == 7 }
	s.fetch = func(context.Context) (edgenative.Live, error) {
		a := answers[0]
		answers = answers[1:]
		if err, ok := a.(error); ok {
			return edgenative.Live{}, err
		}
		return a.(edgenative.Live), nil
	}
	var ps []esPoint
	for range 6 {
		now = now.Add(10 * time.Second)
		ps = append(ps, s.sample(context.Background(), nil, now))
	}
	for i, want := range []struct {
		edge, since             bool
		accepted, nat, lua, idl int64
	}{{true, false, 0, 0, 0, 0}, {true, true, 60, 30, 10, 30}, {true, false, 0, 0, 0, 0}, {false, false, 0, 0, 0, 0}, {true, false, 0, 0, 0, 0}, {true, true, 10, 10, 0, 5}} {
		p := ps[i]
		if p.Edge != want.edge || p.Since != want.since || p.Accepted != want.accepted || p.Native != want.nat || p.Lua != want.lua || p.TLSIdle != want.idl {
			t.Errorf("sample %d = %+v, want %+v", i, p, want)
		}
	}
	if p := ps[1]; p.WorkerPct != 90 || p.LateMs != 9 || p.EdgeCPU != 10 {
		t.Errorf("workers: %+v", p)
	}
	o := esSum(ps)
	if o.Accepted == nil || *o.Accepted != 3.5 || *o.Native != 2 || *o.Lua != 0.5 || *o.Active != 12 {
		t.Errorf("the sum is over the time that is known: %+v", o)
	}
	if o := esSum(ps[3:4]); o.Active != nil || o.Accepted != nil || o.EdgeCPU != nil {
		t.Errorf("an edge that did not answer has numbers: %+v", o)
	}
}

func TestEdgeStatsReport(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var all []esPoint
	for i := esPoints - 1; i >= 0; i-- {
		p := esPoint{At: now.Unix() - int64(i*10), Sec: 10, Edge: true, Since: true, Active: 100}
		p.Lines[esReq] = 50
		if i < 6 {
			p.Lines[esReq], p.Lines[es5xx], p.Active, p.WorkerPct, p.Shed = 600, 300, 2000, 95, 1
		}
		all = append(all, p)
	}
	live := esLive(1, 1, 1, 3)
	live.TLSClients = []edgenative.LiveTLSClient{{IP: "203.0.113.9", Idle: 700}, {IP: "127.0.0.1", Idle: 9000}, {IP: "2001:db8::/64", Idle: 600, Used: 500}}
	o := edgeStatsReport(now, 24*time.Hour, 0, all, live, nil)
	if len(o.Series) < 140 || len(o.Series) > esSeries+1 {
		t.Errorf("%d points for a day", len(o.Series))
	}
	if o.Now == nil || o.Now.Requests != 60 || o.Usual == nil || o.Usual.Requests != 5 || o.Usual.Active != 100 || o.Usual.Hours != 24 {
		t.Errorf("now %+v usual %+v", o.Now, o.Usual)
	}
	var said []string
	for _, s := range o.Signs {
		said = append(said, s.What)
	}
	text := strings.Join(said, "\n")
	for _, want := range []string{"95 % of the connections", "6 questions", "50 % of the answers", "60 requests a second, and 5.0", "2000 open connections, and 100", "203.0.113.9 opened 700 TLS"} {
		if !strings.Contains(text, want) {
			t.Errorf("no sign of %q in\n%s", want, text)
		}
	}
	if o.State != "critical" || len(o.Signs) != 6 {
		t.Errorf("state %s, %d signs:\n%s", o.State, len(o.Signs), text)
	}
	if !o.TLSClients[1].Proxy || o.TLSClients[0].Proxy || o.Edge.TLSClients != nil {
		t.Errorf("clients %+v", o.TLSClients)
	}

	// quiet, an hour, and an edge that is too old
	o = edgeStatsReport(now, time.Hour, 0, all[:400], edgenative.Live{}, edgenative.ErrNoLive)
	if o.Edge != nil || o.State != "warn" || len(o.Signs) != 1 || len(o.Series) != 0 {
		t.Errorf("an old edge: %+v", o)
	}
	if b, err := json.Marshal(o); err != nil || strings.Contains(string(b), "null") {
		t.Errorf("%v %s", err, b)
	}
	// a daemon that has just started
	live.TLSClients = nil
	if o = edgeStatsReport(now, time.Hour, 0, nil, live, nil); o.Usual != nil || o.State != "unknown" || o.Now != nil {
		t.Errorf("no sample yet: %s %+v", o.State, o.Now)
	}
	// few points; the oldest first, whichever worker has it
	live.Now, live.Doing = 1000, nil
	for i := range int64(80) {
		live.Doing = append(live.Doing, edgenative.LiveRequest{Since: 1000 - i%40})
	}
	o = edgeStatsReport(now, time.Hour, 12, all, live, nil)
	if d := o.Edge.Doing; len(d) != esDoing || d[0].Secs != 39 || d[1].Secs != 39 || d[59].Secs != 10 || len(o.Series) > 13 {
		t.Errorf("%d told, %d points: %+v", len(d), len(o.Series), d[:2])
	}
	// the edge served what the daemon has no line of; and its TLS is not counted
	p := esPoint{At: now.Unix(), Sec: 10, Edge: true, Since: true, Served: 500}
	o = edgeStatsReport(now, time.Hour, 0, []esPoint{p}, live, nil)
	if o.State != "warn" || len(o.Signs) != 1 || !strings.Contains(o.Signs[0].What, "50 requests a second") || o.Now.TLSIdle != nil {
		t.Errorf("lines that do not come: %+v %+v", o.Signs, o.Now)
	}
}

func TestEdgeStatsRing(t *testing.T) {
	s := &esStore{}
	for i := range int64(esPoints + 7) {
		s.add(esPoint{At: i})
	}
	all := s.since(-1)
	if len(all) != esPoints || all[0].At != 7 || all[len(all)-1].At != esPoints+6 {
		t.Fatalf("%d points, %d to %d", len(all), all[0].At, all[len(all)-1].At)
	}
	if got := s.since(esPoints + 4); len(got) != 2 {
		t.Errorf("%d points after", len(got))
	}
}

func TestEdgeStatsOwn(t *testing.T) {
	if n, ok := procTicks(os.Getpid()); !ok || n < 0 {
		t.Errorf("own ticks %d %v", n, ok)
	}
	if _, ok := procTicks(-1); ok {
		t.Error("a process that is not there")
	}
	if ownRSS() < 1<<20 {
		t.Error("no memory of its own")
	}
	was := esAsked.asked.Load()
	esAsked.begin()
	esAsked.begin()
	esAsked.end(time.Millisecond)
	esAsked.end(time.Millisecond)
	if esAsked.asked.Load() != was+2 || esAsked.now.Load() != 0 || esAsked.most.Load() < 2 {
		t.Errorf("asked %d now %d most %d", esAsked.asked.Load()-was, esAsked.now.Load(), esAsked.most.Load())
	}
}

// Only the daemon's own question is left out: not a visitor's request that looks like it.
func TestEdgeStatsAsk(t *testing.T) {
	for _, c := range []struct {
		ip, uri string
		own     bool
	}{{"127.0.0.1", "/cfm-admin/edge-stats?doing", true}, {"::1", "/cfm-admin/edge-stats", true}, {"198.51.100.7", "/cfm-admin/edge-stats", false},
		{"127.0.0.1", "/cfm-admin/edge-stats-x", false}, {"127.0.0.1", "/", false}} {
		if got := isEdgeStatsAsk(&LogRec{IP: c.ip, URI: c.uri}); got != c.own {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// The same for its question to the panel ports: by the address, the program and the two paths.
func TestPanelFrontDoorAsk(t *testing.T) {
	for _, c := range []struct {
		ip, uri, ua string
		own         bool
		method, up  string
	}{
		{"127.0.0.1", "/", firewall.PanelFrontDoorUA, true, "GET", "cfm_panel_origin"},
		{"127.0.0.1", "/__cfm_challenge?next=%2F", firewall.PanelFrontDoorBrowserUA, true, "GET", "cfm_panel_2083"},
		{"127.0.0.1", "/", firewall.PanelFrontDoorUA, false, "GET", "cfm_apache"}, // a site's
		{"127.0.0.1", "/?x=1", firewall.PanelFrontDoorUA, false, "POST", "cfm_panel_origin"},
		{"203.0.113.7", "/", firewall.PanelFrontDoorUA, false, "GET", "cfm_panel_origin"},
		{"127.0.0.1", "/", "curl/8", false, "GET", "cfm_panel_origin"},
		{"127.0.0.1", "/wp-login.php", firewall.PanelFrontDoorUA, false, "GET", "cfm_panel_origin"},
	} {
		if got := isPanelFrontDoorAsk(&LogRec{IP: c.ip, URI: c.uri, UA: c.ua, Method: c.method, UpstreamName: c.up}); got != c.own {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
