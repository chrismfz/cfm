package webdetector

import (
	"testing"
	"time"
)

// A WebSocket's log line comes when it closes, with the hours it was open as
// its times. They are no answer time of the site's.
func TestWebSocketTimeIsNoAnswerTime(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute})
	now := float64(time.Now().Unix())
	for i, r := range []LogRec{
		{Status: 200, RT: 0.5, URT: 0.4, URI: "/"},
		{Status: 101, RT: 14400, URT: 14400, URI: "/ui/myterminal/ws"},
	} {
		r.TS, r.IP, r.Host, r.Method, r.UpstreamName = now+float64(i)*0.001, "192.0.2.7", "ws.example.gr", "get", "cfm_apache"
		e.ingest(r, "raw")
	}
	// Nor a quick answer: the average is the page's alone.
	rows := e.TopShort(10)
	if len(rows) != 1 || rows[0].ProcAvgSec != 0.5 {
		t.Errorf("the list: %+v, want one vhost answering in 0.5 s", rows)
	}
	if d := e.HostDetail("ws.example.gr", 5); d.ProcAvgSec != 0.5 {
		t.Errorf("the vhost: %.3f s, want 0.5", d.ProcAvgSec)
	}
	ws := LogRec{Status: 101, RT: 14400, URT: 14400, Upstream: true, UpstreamName: "cfm_apache"}
	if s := originSeconds(ws); s != 0 {
		t.Errorf("abuse shadow: a WebSocket counts %.0f s of origin time, want 0", s)
	}
	if ms := tmOriginMs(ws); ms != 0 {
		t.Errorf("traffic mix: a WebSocket counts %d ms of origin time, want 0", ms)
	}
}
